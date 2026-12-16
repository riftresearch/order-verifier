package main

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"

	verifier "github.com/riftresearch/order-verifier/go"
)

type oracleRequest struct {
	Mode              string                       `json:"mode"`
	RootCertPEM       string                       `json:"root_cert_pem"`
	Commitment        *verifier.OrderCommitment    `json:"commitment"`
	OrderResponse     *verifier.OrderResponse      `json:"order_response"`
	OrderResponseJSON *string                      `json:"order_response_json"`
	ExpectedTerms     *verifier.ExpectedOrderTerms `json:"expected_terms"`
	Now               *string                      `json:"now"`
}

type oracleResponse struct {
	Valid        bool             `json:"valid"`
	Error        string           `json:"error,omitempty"`
	Verified     *verifiedSummary `json:"verified,omitempty"`
	VerifiedRoot *rootSummary     `json:"verified_root,omitempty"`
}

type rootSummary struct {
	RootKeyID string `json:"root_key_id"`
	DERSHA256 string `json:"der_sha256"`
	SKI       string `json:"ski"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
}

type verifiedSummary struct {
	Version                uint32  `json:"version"`
	RootKeyID              string  `json:"root_key_id"`
	SignerKeyID            string  `json:"signer_key_id"`
	SignerPublicKeySHA256  string  `json:"signer_public_key_sha256"`
	SANDNS                 string  `json:"san_dns"`
	NotBefore              string  `json:"not_before"`
	NotAfter               string  `json:"not_after"`
	OrderID                string  `json:"order_id"`
	QuoteID                string  `json:"quote_id"`
	Format                 string  `json:"format"`
	DepositAddress         string  `json:"deposit_address"`
	From                   string  `json:"from"`
	To                     string  `json:"to"`
	AmountIn               string  `json:"amount_in"`
	ToAddress              string  `json:"to_address"`
	RefundAddress          *string `json:"refund_address"`
	IntegratorFeeBps       *uint16 `json:"integrator_fee_bps"`
	IntegratorFeeRecipient *string `json:"integrator_fee_recipient"`
	DepositDeadline        string  `json:"deposit_deadline"`
	DepositDeadlineNs      string  `json:"deposit_deadline_ns"`
	SignedAt               string  `json:"signed_at"`
	SignedAtNs             string  `json:"signed_at_ns"`
}

func evalOne(req oracleRequest) oracleResponse {
	root, err := verifier.ParseRootCertPEM(req.RootCertPEM)
	if err != nil {
		return oracleResponse{Valid: false, Error: err.Error()}
	}
	if req.Mode == "root_cert" {
		return oracleResponse{
			Valid: true,
			VerifiedRoot: &rootSummary{
				RootKeyID: root.KeyID(),
				DERSHA256: root.DERSHA256(),
				SKI:       root.SKIHex(),
				NotBefore: verifier.FormatRFC3339AutoSi(root.NotBefore()),
				NotAfter:  verifier.FormatRFC3339AutoSi(root.NotAfter()),
			},
		}
	}

	var res *verifier.VerifiedOrderCommitment
	switch req.Mode {
	case "commitment_historical":
		res, err = verifier.VerifyOrderCommitmentHistorical(root, req.Commitment)
	case "commitment_for_deposit":
		if req.Now == nil {
			return oracleResponse{Valid: false, Error: "missing now"}
		}
		now, parseErr := verifier.ParseRFC3339Strict(*req.Now)
		if parseErr != nil {
			return oracleResponse{Valid: false, Error: parseErr.Error()}
		}
		res, err = verifier.VerifyOrderCommitmentForDeposit(root, req.Commitment, req.ExpectedTerms, now)
	case "order_response_historical":
		res, err = verifier.VerifyOrderResponseHistorical(root, req.OrderResponse)
	case "order_response_for_deposit":
		if req.Now == nil {
			return oracleResponse{Valid: false, Error: "missing now"}
		}
		now, parseErr := verifier.ParseRFC3339Strict(*req.Now)
		if parseErr != nil {
			return oracleResponse{Valid: false, Error: parseErr.Error()}
		}
		res, err = verifier.VerifyOrderResponseForDeposit(root, req.OrderResponse, req.ExpectedTerms, now)
	case "order_response_json_historical":
		if req.OrderResponseJSON == nil {
			return oracleResponse{Valid: false, Error: "missing order_response_json"}
		}
		res, err = verifier.VerifyOrderResponseJSONHistorical(root, []byte(*req.OrderResponseJSON))
	case "order_response_json_for_deposit":
		if req.OrderResponseJSON == nil || req.Now == nil {
			return oracleResponse{Valid: false, Error: "missing order_response_json or now"}
		}
		now, parseErr := verifier.ParseRFC3339Strict(*req.Now)
		if parseErr != nil {
			return oracleResponse{Valid: false, Error: parseErr.Error()}
		}
		res, err = verifier.VerifyOrderResponseJSONForDeposit(root, []byte(*req.OrderResponseJSON), req.ExpectedTerms, now)
	default:
		return oracleResponse{Valid: false, Error: "unknown mode"}
	}
	if err != nil {
		return oracleResponse{Valid: false, Error: err.Error()}
	}
	p := res.Payload
	return oracleResponse{
		Valid: true,
		Verified: &verifiedSummary{
			Version:                p.Version,
			RootKeyID:              root.KeyID(),
			SignerKeyID:            res.Cert.SignerKeyID,
			SignerPublicKeySHA256:  res.Cert.SignerPublicKeySHA256,
			SANDNS:                 res.Cert.SANDNS,
			NotBefore:              verifier.FormatRFC3339AutoSi(res.Cert.NotBefore),
			NotAfter:               verifier.FormatRFC3339AutoSi(res.Cert.NotAfter),
			OrderID:                p.OrderID,
			QuoteID:                p.QuoteID,
			Format:                 p.Format,
			DepositAddress:         p.DepositAddress,
			From:                   p.From,
			To:                     p.To,
			AmountIn:               p.AmountIn,
			ToAddress:              p.ToAddress,
			RefundAddress:          p.RefundAddress,
			IntegratorFeeBps:       p.IntegratorFeeBps,
			IntegratorFeeRecipient: p.IntegratorFeeRecipient,
			DepositDeadline:        verifier.FormatRFC3339AutoSi(p.DepositDeadline),
			DepositDeadlineNs:      verifier.EpochNanosString(p.DepositDeadline),
			SignedAt:               verifier.FormatRFC3339AutoSi(p.SignedAt),
			SignedAtNs:             verifier.EpochNanosString(p.SignedAt),
		},
	}
}

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 1024*1024), 16*1024*1024)
	enc := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req oracleRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(oracleResponse{Valid: false, Error: err.Error()})
			continue
		}
		_ = enc.Encode(evalOne(req))
	}
}
