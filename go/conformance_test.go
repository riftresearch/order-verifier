package verifier

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

type conformanceSuite struct {
	SpecVersion int          `json:"spec_version"`
	Vectors     []testVector `json:"vectors"`
}

type testVector struct {
	ID                string              `json:"id"`
	Description       string              `json:"description"`
	Mode              string              `json:"mode"`
	RootCertPEM       string              `json:"root_cert_pem"`
	Commitment        *OrderCommitment    `json:"commitment"`
	OrderResponse     *OrderResponse      `json:"order_response"`
	OrderResponseJSON *string             `json:"order_response_json"`
	ExpectedTerms     *ExpectedOrderTerms `json:"expected_terms"`
	Now               *string             `json:"now"`
	ExpectValid       bool                `json:"expect_valid"`
	Expected          *expectedVerified   `json:"expected"`
	ExpectedRoot      *expectedRoot       `json:"expected_root"`
}

type expectedRoot struct {
	RootKeyID string `json:"root_key_id"`
	DERSHA256 string `json:"der_sha256"`
	SKI       string `json:"ski"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
}

type expectedVerified struct {
	Version               uint32  `json:"version"`
	RootKeyID             string  `json:"root_key_id"`
	SignerKeyID           string  `json:"signer_key_id"`
	SignerPublicKeySHA256 string  `json:"signer_public_key_sha256"`
	SANDNS                string  `json:"san_dns"`
	NotBefore             string  `json:"not_before"`
	NotAfter              string  `json:"not_after"`
	OrderID               string  `json:"order_id"`
	QuoteID               string  `json:"quote_id"`
	Format                string  `json:"format"`
	DepositAddress        string  `json:"deposit_address"`
	From                  string  `json:"from"`
	To                    string  `json:"to"`
	AmountIn              string  `json:"amount_in"`
	ToAddress             string  `json:"to_address"`
	RefundAddress         *string `json:"refund_address"`
	IntegratorFeeBps      *uint16 `json:"integrator_fee_bps"`
	IntegratorFeeRecip    *string `json:"integrator_fee_recipient"`
	DepositDeadline       string  `json:"deposit_deadline"`
	DepositDeadlineNs     string  `json:"deposit_deadline_ns"`
	SignedAt              string  `json:"signed_at"`
	SignedAtNs            string  `json:"signed_at_ns"`
}

func TestProdRootCertMatchesCanonicalAndFingerprints(t *testing.T) {
	canonical, err := os.ReadFile(filepath.Join("..", "certs", "prod-commitment-root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if ProdCommitmentRootCertPEM() != string(canonical) {
		t.Fatal("embedded prod_root_cert.pem does not match certs/prod-commitment-root.pem")
	}
	root := ProdRootCert()
	if root.KeyID() != "81f09783d35cbf87" {
		t.Fatalf("key_id: got %s", root.KeyID())
	}
	if root.SKIHex() != "6d59f3cdb5e1f17e7bf4956f99a5d54756364ab8" {
		t.Fatalf("ski: got %s", root.SKIHex())
	}
	if root.DERSHA256() != "cb6a66c19099035a7619fe4246190a6b778ab52bcdf08672458528782c5e47c0" {
		t.Fatalf("der_sha256: got %s", root.DERSHA256())
	}
	pemSum := sha256.Sum256([]byte(ProdCommitmentRootCertPEM()))
	if hex.EncodeToString(pemSum[:]) != "0006687e15e85a8e3151c2311bc926c3e386f79d478233093e018ae99f69f78c" {
		t.Fatalf("pem_sha256: got %x", pemSum)
	}

	// Independent cross-check with Go 1.27 stdlib crypto/x509 on production root cert
	blk, _ := pem.Decode(canonical)
	if blk == nil {
		t.Fatal("pem.Decode failed")
	}
	stdCert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("stdlib x509.ParseCertificate failed on prod root: %v", err)
	}
	if err := stdCert.CheckSignatureFrom(stdCert); err != nil {
		t.Fatalf("stdlib CheckSignatureFrom failed on prod root: %v", err)
	}
}

func TestConformanceVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "vectors", "conformance.json"))
	if err != nil {
		t.Fatal(err)
	}
	var suite conformanceSuite
	if err := json.Unmarshal(raw, &suite); err != nil {
		t.Fatal(err)
	}
	if suite.SpecVersion != 1 || len(suite.Vectors) < 100 {
		t.Fatalf("unexpected suite spec=%d count=%d", suite.SpecVersion, len(suite.Vectors))
	}

	for _, v := range suite.Vectors {
		t.Run(v.ID, func(t *testing.T) {
			if v.Mode == "root_cert" {
				root, err := ParseRootCertPEM(v.RootCertPEM)
				if (err == nil) != v.ExpectValid {
					t.Fatalf("root_cert: expected valid=%v, got err=%v", v.ExpectValid, err)
				}
				if err == nil && v.ExpectedRoot != nil {
					exp := v.ExpectedRoot
					if root.KeyID() != exp.RootKeyID || root.DERSHA256() != exp.DERSHA256 ||
						root.SKIHex() != exp.SKI ||
						FormatRFC3339AutoSi(root.NotBefore()) != exp.NotBefore ||
						FormatRFC3339AutoSi(root.NotAfter()) != exp.NotAfter {
						t.Fatalf("root summary mismatch")
					}
				}
				return
			}

			root, err := ParseRootCertPEM(v.RootCertPEM)
			if err != nil {
				t.Fatalf("failed to parse root cert: %v", err)
			}

			var res *VerifiedOrderCommitment
			switch v.Mode {
			case "commitment_historical":
				res, err = VerifyOrderCommitmentHistorical(root, v.Commitment)
			case "commitment_for_deposit":
				now, parseErr := ParseRFC3339Strict(*v.Now)
				if parseErr != nil {
					t.Fatal(parseErr)
				}
				res, err = VerifyOrderCommitmentForDeposit(root, v.Commitment, v.ExpectedTerms, now)
			case "order_response_historical":
				res, err = VerifyOrderResponseHistorical(root, v.OrderResponse)
			case "order_response_for_deposit":
				now, parseErr := ParseRFC3339Strict(*v.Now)
				if parseErr != nil {
					t.Fatal(parseErr)
				}
				res, err = VerifyOrderResponseForDeposit(root, v.OrderResponse, v.ExpectedTerms, now)
			case "order_response_json_historical":
				res, err = VerifyOrderResponseJSONHistorical(root, []byte(*v.OrderResponseJSON))
			case "order_response_json_for_deposit":
				now, parseErr := ParseRFC3339Strict(*v.Now)
				if parseErr != nil {
					t.Fatal(parseErr)
				}
				res, err = VerifyOrderResponseJSONForDeposit(root, []byte(*v.OrderResponseJSON), v.ExpectedTerms, now)
			default:
				t.Fatalf("unknown mode %q", v.Mode)
			}

			if (err == nil) != v.ExpectValid {
				t.Fatalf("expected valid=%v, got err=%v", v.ExpectValid, err)
			}
			if err == nil && v.Expected != nil {
				exp := v.Expected
				p := res.Payload
				if p.Version != exp.Version ||
					root.KeyID() != exp.RootKeyID ||
					res.Cert.SignerKeyID != exp.SignerKeyID ||
					res.Cert.SignerPublicKeySHA256 != exp.SignerPublicKeySHA256 ||
					res.Cert.SANDNS != exp.SANDNS ||
					FormatRFC3339AutoSi(res.Cert.NotBefore) != exp.NotBefore ||
					FormatRFC3339AutoSi(res.Cert.NotAfter) != exp.NotAfter ||
					p.OrderID != exp.OrderID || p.QuoteID != exp.QuoteID || p.Format != exp.Format ||
					p.DepositAddress != exp.DepositAddress || p.From != exp.From || p.To != exp.To ||
					p.AmountIn != exp.AmountIn || p.ToAddress != exp.ToAddress ||
					!strPtrEqual(p.RefundAddress, exp.RefundAddress) ||
					!u16PtrEqual(p.IntegratorFeeBps, exp.IntegratorFeeBps) ||
					!strPtrEqual(p.IntegratorFeeRecipient, exp.IntegratorFeeRecip) ||
					FormatRFC3339AutoSi(p.DepositDeadline) != exp.DepositDeadline ||
					EpochNanosString(p.DepositDeadline) != exp.DepositDeadlineNs ||
					FormatRFC3339AutoSi(p.SignedAt) != exp.SignedAt ||
					EpochNanosString(p.SignedAt) != exp.SignedAtNs {
					t.Fatalf("verified summary mismatch: got %+v want %+v", res, exp)
				}
			}
		})
	}
}
