package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	verifier "github.com/riftresearch/order-verifier/go"
)

type req struct {
	Mode          string                       `json:"mode"`
	RootCertPEM   string                       `json:"root_cert_pem"`
	Commitment    *verifier.OrderCommitment    `json:"commitment"`
	ExpectedTerms *verifier.ExpectedOrderTerms `json:"expected_terms"`
	Now           *string                      `json:"now"`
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

func evalOne(r req) map[string]any {
	root, err := verifier.ParseRootCert(r.RootCertPEM)
	if err != nil {
		return map[string]any{"valid": false, "error": err.Error()}
	}
	if r.Mode == "root_cert" {
		return map[string]any{"valid": true}
	}
	if r.Mode != "verify" {
		return map[string]any{"valid": false, "error": "unknown mode"}
	}
	if r.Now == nil {
		return map[string]any{"valid": false, "error": "missing now"}
	}
	now, pe := time.Parse(time.RFC3339Nano, *r.Now)
	if pe != nil {
		return map[string]any{"valid": false, "error": pe.Error()}
	}
	p, err := verifier.Verify(root, r.Commitment, r.ExpectedTerms, now)
	if err != nil {
		return map[string]any{"valid": false, "error": err.Error()}
	}
	return map[string]any{
		"valid": true,
		"verified": map[string]any{
			"version":  p.Version,
			"order_id": p.OrderID, "quote_id": p.QuoteID, "format": p.Format,
			"deposit_address": p.DepositAddress, "from": p.From, "to": p.To,
			"quoted_amount_in": p.QuotedAmountIn, "to_address": p.ToAddress, "refund_address": p.RefundAddress,
			"integrator_fee_bps": p.IntegratorFeeBps, "integrator_fee_recipient": p.IntegratorFeeRecipient,
			"deposit_deadline": fmtAuto(p.DepositDeadline), "deposit_deadline_ns": epochNanosString(p.DepositDeadline),
			"signed_at": fmtAuto(p.SignedAt), "signed_at_ns": epochNanosString(p.SignedAt),
		},
	}
}

func main() {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 1024*1024), 16*1024*1024)
	enc := json.NewEncoder(os.Stdout)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var r req
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			_ = enc.Encode(map[string]any{"valid": false, "error": err.Error()})
			continue
		}
		_ = enc.Encode(evalOne(r))
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
