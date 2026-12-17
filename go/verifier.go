// Package verifier verifies Rift ML-DSA-65 (FIPS 204) + RFC 9881 X.509 order commitments offline.
// See https://github.com/riftresearch/order-verifier/blob/main/SPEC.md.
package verifier

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

//go:embed prod_root_cert.pem
var prodRootPEM string

// ProdRootCertPEM returns the pinned Root CA PEM.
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

var prodRootCert = sync.OnceValue(func() *RootCert {
	r, err := ParseRootCert(prodRootPEM)
	if err != nil {
		panic("invalid pinned prod root cert: " + err.Error())
	}
	return r
})

// ProdRootCert returns the parsed pinned Root CA.
func ProdRootCert() *RootCert { return prodRootCert() }

// RootCert is a parsed X.509 trust anchor. The zero value is invalid; construct via ParseRootCert or ProdRootCert.
type RootCert struct{ pool *x509.CertPool }

// OrderCommitment is the `commitment` object returned by Rift's order endpoints.
type OrderCommitment struct {
	Algorithm        string `json:"algorithm"`
	CertificateChain string `json:"certificate_chain"`
	Payload          string `json:"payload"`
	Signature        string `json:"signature"`
}

// ExpectedOrderTerms holds the caller's own request values, matched exactly
// except 0x + 40-hex EVM addresses in ToAddress, RefundAddress, and
// IntegratorFeeRecipient, and <chain>.<asset> strings in From and To (except
// Base58 Solana mint addresses), which match ASCII-case-insensitively.
// Nil QuoteID or OrderID skips that check; nil RefundAddress, IntegratorFeeBps,
// or IntegratorFeeRecipient requires null in the payload. Format is required ("formatted" or "raw").
type ExpectedOrderTerms struct {
	QuoteID                *string `json:"quote_id"`
	OrderID                *string `json:"order_id"`
	Format                 string  `json:"format"`
	From                   string  `json:"from"`
	To                     string  `json:"to"`
	QuotedAmountIn         string  `json:"quoted_amount_in"`
	ToAddress              string  `json:"to_address"`
	RefundAddress          *string `json:"refund_address"`
	IntegratorFeeBps       *uint16 `json:"integrator_fee_bps"`
	IntegratorFeeRecipient *string `json:"integrator_fee_recipient"`
}

// OrderPayload is the verified order payload returned by Verify.
type OrderPayload struct {
	Version                uint32    `json:"version"`
	OrderID                string    `json:"order_id"`
	QuoteID                string    `json:"quote_id"`
	Format                 string    `json:"format"`
	DepositAddress         string    `json:"deposit_address"`
	From                   string    `json:"from"`
	To                     string    `json:"to"`
	QuotedAmountIn         string    `json:"quoted_amount_in"`
	ToAddress              string    `json:"to_address"`
	RefundAddress          *string   `json:"refund_address"`
	IntegratorFeeBps       *uint16   `json:"integrator_fee_bps"`
	IntegratorFeeRecipient *string   `json:"integrator_fee_recipient"`
	DepositDeadline        time.Time `json:"deposit_deadline"`
	SignedAt               time.Time `json:"signed_at"`
}

// ParseRootCert parses a single PEM-encoded Root CA certificate.
func ParseRootCert(pemStr string) (*RootCert, error) {
	certs, err := parsePEM(pemStr, 1)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(certs[0])
	return &RootCert{pool: pool}, nil
}

// Verify validates c against root and exp at time now (must be >= 1970-01-01T00:00:00Z)
// and returns the signed payload. It does not enforce DepositDeadline; check it before sending funds.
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
	if err != nil {
		return nil, fmt.Errorf("invalid signature: %w", err)
	}
	if err := mldsa.Verify(pk, []byte(DomainPrefix+c.Payload), sig, nil); err != nil {
		return nil, fmt.Errorf("invalid payload signature: %w", err)
	}
	var p OrderPayload
	if err := json.Unmarshal([]byte(c.Payload), &p, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("invalid payload JSON: %w", err)
	}
	if p.Version != 1 || (p.Format != "raw" && p.Format != "formatted") ||
		p.OrderID == "" || p.QuoteID == "" || p.DepositAddress == "" ||
		p.From == "" || p.To == "" || p.QuotedAmountIn == "" || p.ToAddress == "" ||
		p.DepositDeadline.IsZero() || p.SignedAt.IsZero() {
		return nil, errors.New("invalid required payload field")
	}
	p.DepositDeadline, p.SignedAt = p.DepositDeadline.UTC(), p.SignedAt.UTC()
	checks := []struct {
		field string
		ok    bool
	}{
		{"quote_id", exp.QuoteID == nil || *exp.QuoteID == p.QuoteID},
		{"order_id", exp.OrderID == nil || *exp.OrderID == p.OrderID},
		{"format", exp.Format == p.Format},
		{"from", sameAsset(exp.From, p.From)},
		{"to", sameAsset(exp.To, p.To)},
		{"quoted_amount_in", exp.QuotedAmountIn == p.QuotedAmountIn},
		{"to_address", sameAddr(exp.ToAddress, p.ToAddress)},
		{"refund_address", sameOptAddr(exp.RefundAddress, p.RefundAddress)},
		{"integrator_fee_bps", ptrEq(exp.IntegratorFeeBps, p.IntegratorFeeBps)},
		{"integrator_fee_recipient", sameOptAddr(exp.IntegratorFeeRecipient, p.IntegratorFeeRecipient)},
	}
	for _, ch := range checks {
		if !ch.ok {
			return nil, fmt.Errorf("expected order term mismatch: %s", ch.field)
		}
	}
	return &p, nil
}

func parsePEM(pemStr string, maxBlocks int) ([]*x509.Certificate, error) {
	if len(pemStr) > MaxChainPEMBytes {
		return nil, errors.New("PEM too large")
	}
	var out []*x509.Certificate
	for rest := bytes.TrimSpace([]byte(pemStr)); len(rest) > 0; rest = bytes.TrimSpace(rest) {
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

func eqASCIIFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func isSolMint(s string) bool {
	if len(s) < 32 || len(s) > 44 {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if !((b >= '1' && b <= '9') || (b >= 'A' && b <= 'Z' && b != 'I' && b != 'O') || (b >= 'a' && b <= 'z' && b != 'l')) {
			return false
		}
	}
	return true
}

func sameAsset(a, b string) bool {
	if a == b {
		return true
	}
	ca, ta, okA := strings.Cut(a, ".")
	cb, tb, okB := strings.Cut(b, ".")
	if !okA || !okB || !eqASCIIFold(ca, cb) {
		return false
	}
	if eqASCIIFold(ca, "solana") && (isSolMint(ta) || isSolMint(tb)) {
		return ta == tb
	}
	return eqASCIIFold(ta, tb)
}

func sameAddr(a, b string) bool {
	if a == b {
		return true
	}
	if len(a) != 42 || len(b) != 42 || a[:2] != "0x" || b[:2] != "0x" {
		return false
	}
	ab, errA := hex.DecodeString(a[2:])
	bb, errB := hex.DecodeString(b[2:])
	return errA == nil && errB == nil && bytes.Equal(ab, bb)
}

func sameOptAddr(a, b *string) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && sameAddr(*a, *b))
}

func ptrEq[T comparable](a, b *T) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}
