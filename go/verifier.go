// Package verifier verifies Rift ML-DSA-65 (FIPS 204) + RFC 9881 X.509 order commitments offline (SPEC.md).
package verifier

import (
	"crypto/mldsa"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

//go:embed prod_root_cert.pem
var prodRootPEM string

// ProdRootCertPEM returns the pinned production Root CA PEM.
func ProdRootCertPEM() string { return prodRootPEM }

const (
	Algorithm        = "ml-dsa-65"
	SignerSANDNS     = "order-commitment-signer.rift.internal"
	DomainPrefix     = "rift/order-commitment/v1\n"
	MaxChainLen      = 4
	MaxChainPEMBytes = 128 * 1024
	MaxCertDERBytes  = 16 * 1024
	MaxPayloadBytes  = 16 * 1024
	MaxSigB64Bytes   = 8 * 1024
)

// ProdRootCert returns the parsed pinned production Root CA.
var ProdRootCert = sync.OnceValue(func() *RootCert {
	r, err := ParseRootCert(prodRootPEM)
	if err != nil {
		panic("invalid pinned prod root cert: " + err.Error())
	}
	return r
})

type RootCert struct{ pool *x509.CertPool }

type OrderCommitment struct {
	Algorithm        string `json:"algorithm"`
	CertificateChain string `json:"certificate_chain"`
	Payload          string `json:"payload"`
	Signature        string `json:"signature"`
}

type ExpectedOrderTerms struct {
	QuoteID                *string `json:"quote_id"`
	OrderID                *string `json:"order_id"`
	Format                 string  `json:"format"`
	From                   string  `json:"from"`
	To                     string  `json:"to"`
	AmountIn               string  `json:"amount_in"`
	ToAddress              string  `json:"to_address"`
	RefundAddress          *string `json:"refund_address"`
	IntegratorFeeBps       *uint16 `json:"integrator_fee_bps"`
	IntegratorFeeRecipient *string `json:"integrator_fee_recipient"`
}

type OrderPayload struct {
	Version                uint32    `json:"version"`
	OrderID                string    `json:"order_id"`
	QuoteID                string    `json:"quote_id"`
	Format                 string    `json:"format"`
	DepositAddress         string    `json:"deposit_address"`
	From                   string    `json:"from"`
	To                     string    `json:"to"`
	AmountIn               string    `json:"amount_in"`
	ToAddress              string    `json:"to_address"`
	RefundAddress          *string   `json:"refund_address"`
	IntegratorFeeBps       *uint16   `json:"integrator_fee_bps"`
	IntegratorFeeRecipient *string   `json:"integrator_fee_recipient"`
	DepositDeadline        time.Time `json:"deposit_deadline"`
	SignedAt               time.Time `json:"signed_at"`
}

func ParseRootCert(pemStr string) (*RootCert, error) {
	certs, err := parsePEM(pemStr, 1)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(certs[0])
	return &RootCert{pool: pool}, nil
}

func Verify(root *RootCert, c *OrderCommitment, exp *ExpectedOrderTerms, now time.Time) (*OrderPayload, error) {
	if root == nil || root.pool == nil || c == nil || exp == nil {
		return nil, errors.New("root, commitment, and expected order terms must not be nil")
	}
	if len(c.Payload) > MaxPayloadBytes || len(c.Signature) > MaxSigB64Bytes {
		return nil, errors.New("commitment input exceeds size limit")
	}
	if now.Unix() < 0 {
		return nil, errors.New("timestamp before Unix epoch")
	}
	if c.Algorithm != Algorithm {
		return nil, errors.New("unsupported algorithm")
	}
	certs, err := parsePEM(c.CertificateChain, MaxChainLen)
	if err != nil {
		return nil, err
	}
	leaf := certs[0]
	inters := x509.NewCertPool()
	for _, ic := range certs[1:] {
		inters.AddCert(ic)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         root.pool,
		Intermediates: inters,
		DNSName:       SignerSANDNS,
		CurrentTime:   now.UTC().Truncate(time.Second),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return nil, fmt.Errorf("certificate chain verification failed: %w", err)
	}
	pk, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok || pk.Parameters() != mldsa.MLDSA65() || leaf.IsCA || !allMLDSA65(chains[0]) {
		return nil, errors.New("certificate chain must be non-CA leaf using ML-DSA-65")
	}
	sig, err := base64.StdEncoding.DecodeString(c.Signature)
	if err != nil || len(sig) != 3309 {
		return nil, errors.New("invalid signature")
	}
	if err := mldsa.Verify(pk, []byte(DomainPrefix+c.Payload), sig, nil); err != nil {
		return nil, errors.New("invalid payload signature")
	}
	var p OrderPayload
	dec := json.NewDecoder(strings.NewReader(c.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("invalid payload JSON: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("trailing tokens after payload JSON")
	}
	if p.Version != 1 || (p.Format != "raw" && p.Format != "formatted") ||
		p.OrderID == "" || p.QuoteID == "" || p.DepositAddress == "" ||
		p.From == "" || p.To == "" || p.AmountIn == "" || p.ToAddress == "" ||
		p.DepositDeadline.IsZero() || p.SignedAt.IsZero() {
		return nil, errors.New("invalid required payload field")
	}
	p.DepositDeadline, p.SignedAt = p.DepositDeadline.UTC(), p.SignedAt.UTC()
	if (exp.QuoteID != nil && *exp.QuoteID != p.QuoteID) || (exp.OrderID != nil && *exp.OrderID != p.OrderID) ||
		exp.Format != p.Format || exp.From != p.From || exp.To != p.To || exp.AmountIn != p.AmountIn ||
		exp.ToAddress != p.ToAddress || !ptrEq(exp.RefundAddress, p.RefundAddress) ||
		!ptrEq(exp.IntegratorFeeBps, p.IntegratorFeeBps) || !ptrEq(exp.IntegratorFeeRecipient, p.IntegratorFeeRecipient) {
		return nil, errors.New("signed payload does not match expected order terms")
	}
	if !now.Before(p.DepositDeadline) {
		return nil, errors.New("deposit deadline passed")
	}
	return &p, nil
}

func parsePEM(pemStr string, maxBlocks int) ([]*x509.Certificate, error) {
	if len(pemStr) > MaxChainPEMBytes {
		return nil, errors.New("PEM too large")
	}
	var out []*x509.Certificate
	for rest := []byte(strings.TrimSpace(pemStr)); len(rest) > 0; rest = []byte(strings.TrimSpace(string(rest))) {
		if len(out) >= maxBlocks {
			return nil, errors.New("too many PEM blocks")
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) > MaxCertDERBytes {
			return nil, errors.New("invalid PEM certificate")
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid X.509 certificate: %w", err)
		}
		out, rest = append(out, c), next
	}
	if len(out) == 0 {
		return nil, errors.New("empty PEM")
	}
	return out, nil
}

func allMLDSA65(chain []*x509.Certificate) bool {
	for _, c := range chain[:len(chain)-1] {
		if c.SignatureAlgorithm != x509.MLDSA65 {
			return false
		}
	}
	return true
}

func ptrEq[T comparable](a, b *T) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}
