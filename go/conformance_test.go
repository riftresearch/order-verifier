package verifier

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type suite struct {
	SpecVersion int      `json:"spec_version"`
	Vectors     []vector `json:"vectors"`
}

type vector struct {
	ID            string              `json:"id"`
	Mode          string              `json:"mode"`
	RootCertPEM   string              `json:"root_cert_pem"`
	Commitment    *OrderCommitment    `json:"commitment"`
	ExpectedTerms *ExpectedOrderTerms `json:"expected_terms"`
	Now           *string             `json:"now"`
	ExpectValid   bool                `json:"expect_valid"`
	ExpectError   string              `json:"expect_error"`
	Expected      map[string]any      `json:"expected"`
}

func epochNanosString(t time.Time) string {
	u := t.UTC()
	n := big.NewInt(u.Unix())
	n.Mul(n, big.NewInt(1_000_000_000))
	return n.Add(n, big.NewInt(int64(u.Nanosecond()))).String()
}

func fmtAuto(t time.Time) string {
	u := t.UTC()
	base := u.Format("2006-01-02T15:04:05")
	if u.Nanosecond() == 0 {
		return base + "Z"
	}
	f := fmt.Sprintf("%09d", u.Nanosecond())
	n := len(strings.TrimRight(f, "0"))
	if n <= 3 {
		return base + "." + f[:3] + "Z"
	}
	if n <= 6 {
		return base + "." + f[:6] + "Z"
	}
	return base + "." + f + "Z"
}

func TestProdRootCertMatchesCanonical(t *testing.T) {
	canonical, err := os.ReadFile(filepath.Join("..", "certs", "prod-commitment-root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if ProdRootCertPEM() != string(canonical) {
		t.Fatal("embedded prod_root_cert.pem mismatch")
	}
	if ProdRootCert() == nil {
		t.Fatal("nil ProdRootCert")
	}
}

func TestConformanceVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "vectors", "conformance.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s suite
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	for _, v := range s.Vectors {
		t.Run(v.ID, func(t *testing.T) {
			if v.Mode == "root_cert" {
				_, err := ParseRootCert(v.RootCertPEM)
				if (err == nil) != v.ExpectValid {
					t.Fatalf("expect_valid=%v, err=%v", v.ExpectValid, err)
				}
				return
			}
			root, err := ParseRootCert(v.RootCertPEM)
			if err != nil {
				t.Fatalf("bad root: %v", err)
			}
			if v.Mode != "verify" {
				t.Fatalf("unknown mode %s", v.Mode)
			}
			now, pe := time.Parse(time.RFC3339Nano, *v.Now)
			if pe != nil {
				t.Fatal(pe)
			}
			got, err := Verify(root, v.Commitment, v.ExpectedTerms, now)
			if (err == nil) != v.ExpectValid {
				t.Fatalf("expect_valid=%v, err=%v", v.ExpectValid, err)
			}
			if err != nil && v.ExpectError != "" && err.Error() != v.ExpectError {
				t.Fatalf("err=%q, want %q", err.Error(), v.ExpectError)
			}
			if v.ID == "err_live_prod_order_deadline_passed" {
				if _, zerr := Verify(root, v.Commitment, v.ExpectedTerms, time.Time{}); zerr == nil {
					t.Fatal("zero time.Time{} must be rejected")
				}
			}
			if err == nil && v.Expected != nil {
				p := got
				gotJSON, _ := json.Marshal(map[string]any{
					"version":  p.Version,
					"order_id": p.OrderID, "quote_id": p.QuoteID, "format": p.Format,
					"deposit_address": p.DepositAddress, "from": p.From, "to": p.To,
					"amount_in": p.AmountIn, "to_address": p.ToAddress, "refund_address": p.RefundAddress,
					"integrator_fee_bps": p.IntegratorFeeBps, "integrator_fee_recipient": p.IntegratorFeeRecipient,
					"deposit_deadline": fmtAuto(p.DepositDeadline), "deposit_deadline_ns": epochNanosString(p.DepositDeadline),
					"signed_at": fmtAuto(p.SignedAt), "signed_at_ns": epochNanosString(p.SignedAt),
				})
				var gotMap map[string]any
				_ = json.Unmarshal(gotJSON, &gotMap)
				if !reflect.DeepEqual(gotMap, v.Expected) {
					t.Fatalf("summary mismatch:\ngot:  %v\nwant: %v", gotMap, v.Expected)
				}
			}
		})
	}
}
