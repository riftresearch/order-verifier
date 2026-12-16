package verifier

import (
	"crypto/mldsa"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

//go:embed prod_root_cert.pem
var prodCommitmentRootCertPEM string

// ProdCommitmentRootCertPEM returns an immutable copy of the pinned production Root CA PEM.
func ProdCommitmentRootCertPEM() string {
	return prodCommitmentRootCertPEM
}

const (
	CommitmentAlgorithm         = "ml-dsa-65"
	OrderCommitmentVersion      = 1
	OrderCommitmentDomainPrefix = "rift/order-commitment/v1\n"
	MaxPayloadBytes             = 16 * 1024
	MaxSignatureB64Bytes        = 8 * 1024
	MaxOrderJSONBytes           = 256 * 1024

	u256MaxDecimal = "115792089237316195423570985008687907853269984665640564039457584007913129639935"
)

type CommitmentRootCert struct {
	pem               string
	der               []byte
	derSHA256         string
	subjectDer        []byte
	publicKey         *mldsa.PublicKey
	publicKeyRaw      []byte
	keyID             string
	ski               [20]byte
	skiHex            string
	notBefore         time.Time
	notAfter          time.Time
	pathLenConstraint *int
}

func ParseRootCertPEM(pemStr string) (*CommitmentRootCert, error) {
	der, err := decodeStrictPEMDer(pemStr)
	if err != nil {
		return nil, err
	}
	return parseAndValidateRootDer(der, pemStr)
}

func ParseRootCertDER(der []byte) (*CommitmentRootCert, error) {
	return parseAndValidateRootDer(der, "")
}

func (r *CommitmentRootCert) KeyID() string        { return r.keyID }
func (r *CommitmentRootCert) DERSHA256() string    { return r.derSHA256 }
func (r *CommitmentRootCert) SKIHex() string       { return r.skiHex }
func (r *CommitmentRootCert) NotBefore() time.Time { return r.notBefore }
func (r *CommitmentRootCert) NotAfter() time.Time  { return r.notAfter }
func (r *CommitmentRootCert) PublicKey() []byte    { return append([]byte(nil), r.publicKeyRaw...) }

var (
	prodRootOnce sync.Once
	prodRootVal  *CommitmentRootCert
)

func ProdRootCert() *CommitmentRootCert {
	prodRootOnce.Do(func() {
		r, err := ParseRootCertPEM(prodCommitmentRootCertPEM)
		if err != nil {
			panic("pinned production commitment root cert is invalid: " + err.Error())
		}
		prodRootVal = r
	})
	return prodRootVal
}

type VerifiedDelegationCert struct {
	SignerPublicKey       *mldsa.PublicKey
	SignerPublicKeyRaw    []byte
	SignerKeyID           string
	SignerPublicKeySHA256 string
	SANDNS                string
	NotBefore             time.Time
	NotAfter              time.Time
}

type OrderCommitment struct {
	Algorithm        string `json:"algorithm"`
	CertificateChain string `json:"certificate_chain"`
	Payload          string `json:"payload"`
	Signature        string `json:"signature"`
}

type OrderCommitmentPayload struct {
	Version                uint32
	OrderID                string
	QuoteID                string
	Format                 string
	DepositAddress         string
	From                   string
	To                     string
	AmountIn               string
	ToAddress              string
	RefundAddress          *string
	IntegratorFeeBps       *uint16
	IntegratorFeeRecipient *string
	DepositDeadline        time.Time
	SignedAt               time.Time
}

type VerifiedOrderCommitment struct {
	Cert    VerifiedDelegationCert
	Payload OrderCommitmentPayload
}

// ExpectedOrderTerms captures the caller's intended trade parameters, required by all
// pre-deposit verification APIs (SPEC §7).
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

type OrderResponse struct {
	ID                     string           `json:"id"`
	QuoteID                string           `json:"quote_id"`
	Format                 string           `json:"format"`
	DepositAddress         string           `json:"deposit_address"`
	From                   string           `json:"from"`
	To                     string           `json:"to"`
	AmountIn               string           `json:"amount_in"`
	ToAddress              string           `json:"to_address"`
	RefundAddress          *string          `json:"refund_address"`
	IntegratorFeeBps       *uint16          `json:"integrator_fee_bps"`
	IntegratorFeeRecipient *string          `json:"integrator_fee_recipient"`
	DepositDeadline        string           `json:"deposit_deadline"`
	Commitment             *OrderCommitment `json:"commitment"`
}

func VerifyCertificateChain(root *CommitmentRootCert, chainPEM string) (*VerifiedDelegationCert, error) {
	if root == nil {
		return nil, errors.New("root cert must not be nil")
	}
	return verifyCertificateChainInternal(root, chainPEM)
}

// VerifyOrderCommitmentHistorical performs offline historical verification without wall-clock
// expiry, deadline, or caller-intent checks. Payers MUST use VerifyOrderResponseJSONForDeposit
// or VerifyOrderCommitmentForDeposit before broadcasting funds.
func VerifyOrderCommitmentHistorical(root *CommitmentRootCert, c *OrderCommitment) (*VerifiedOrderCommitment, error) {
	if root == nil {
		return nil, errors.New("root cert must not be nil")
	}
	if c == nil {
		return nil, errors.New("commitment must not be nil")
	}
	if len(c.CertificateChain) > MaxChainPEMBytes {
		return nil, fmt.Errorf("certificate_chain exceeds maximum %d bytes", MaxChainPEMBytes)
	}
	if len(c.Payload) > MaxPayloadBytes {
		return nil, fmt.Errorf("payload exceeds maximum %d bytes", MaxPayloadBytes)
	}
	if len(c.Signature) > MaxSignatureB64Bytes {
		return nil, fmt.Errorf("signature exceeds maximum %d bytes", MaxSignatureB64Bytes)
	}
	if !utf8.ValidString(c.Payload) {
		return nil, errors.New("payload must be valid UTF-8")
	}
	if c.Algorithm != CommitmentAlgorithm {
		return nil, fmt.Errorf("unsupported algorithm %q, expected %q", c.Algorithm, CommitmentAlgorithm)
	}
	cert, err := verifyCertificateChainInternal(root, c.CertificateChain)
	if err != nil {
		return nil, err
	}
	sigBytes, err := decodeCanonicalBase64(c.Signature, "signature")
	if err != nil {
		return nil, err
	}
	if len(sigBytes) != MLDSA65SigLen {
		return nil, fmt.Errorf("invalid signature length: expected %d, got %d", MLDSA65SigLen, len(sigBytes))
	}
	msg := make([]byte, 0, len(OrderCommitmentDomainPrefix)+len(c.Payload))
	msg = append(msg, OrderCommitmentDomainPrefix...)
	msg = append(msg, c.Payload...)
	if err := mldsa.Verify(cert.SignerPublicKey, msg, sigBytes, nil); err != nil {
		return nil, fmt.Errorf("invalid order commitment signature: %w", err)
	}

	payload, err := parseAndValidatePayload(c.Payload, cert.NotBefore, cert.NotAfter)
	if err != nil {
		return nil, err
	}
	return &VerifiedOrderCommitment{
		Cert:    *cert,
		Payload: *payload,
	}, nil
}

// VerifyOrderCommitmentForDeposit verifies the commitment, wall-clock cert validity & deposit
// deadline against now, and exact binding against the caller's intended ExpectedOrderTerms.
func VerifyOrderCommitmentForDeposit(
	root *CommitmentRootCert,
	c *OrderCommitment,
	expected *ExpectedOrderTerms,
	now time.Time,
) (*VerifiedOrderCommitment, error) {
	if expected == nil {
		return nil, errors.New("expected trade terms must not be nil")
	}
	verified, err := VerifyOrderCommitmentHistorical(root, c)
	if err != nil {
		return nil, err
	}
	if now.Before(verified.Cert.NotBefore) || now.After(verified.Cert.NotAfter) {
		return nil, errors.New("delegation certificate is not active at now")
	}
	if !now.Before(verified.Payload.DepositDeadline) {
		return nil, errors.New("order deposit deadline has passed")
	}
	if err := checkExpectedTerms(expected, &verified.Payload); err != nil {
		return nil, err
	}
	return verified, nil
}

// VerifyOrderResponseHistorical verifies a pre-parsed OrderResponse for historical reads.
// Prefer VerifyOrderResponseJSONHistorical when consuming raw HTTP JSON.
func VerifyOrderResponseHistorical(root *CommitmentRootCert, order *OrderResponse) (*VerifiedOrderCommitment, error) {
	if order == nil {
		return nil, errors.New("order response must not be nil")
	}
	if order.Commitment == nil {
		return nil, errors.New("order response is missing commitment")
	}
	verified, err := VerifyOrderCommitmentHistorical(root, order.Commitment)
	if err != nil {
		return nil, err
	}
	if err := checkOuterOrderFields(order, &verified.Payload, false); err != nil {
		return nil, err
	}
	return verified, nil
}

// VerifyOrderResponseForDeposit verifies a pre-parsed OrderResponse before depositing.
// Prefer VerifyOrderResponseJSONForDeposit when consuming raw HTTP JSON (Go's encoding/json
// matches struct field names case-insensitively).
func VerifyOrderResponseForDeposit(
	root *CommitmentRootCert,
	order *OrderResponse,
	expected *ExpectedOrderTerms,
	now time.Time,
) (*VerifiedOrderCommitment, error) {
	if order == nil {
		return nil, errors.New("order response must not be nil")
	}
	if order.Commitment == nil {
		return nil, errors.New("order response is missing commitment")
	}
	verified, err := VerifyOrderCommitmentForDeposit(root, order.Commitment, expected, now)
	if err != nil {
		return nil, err
	}
	if err := checkOuterOrderFields(order, &verified.Payload, true); err != nil {
		return nil, err
	}
	return verified, nil
}

// VerifyOrderResponseJSONHistorical is the recommended historical entry point for raw HTTP JSON.
func VerifyOrderResponseJSONHistorical(root *CommitmentRootCert, rawJSON []byte) (*VerifiedOrderCommitment, error) {
	order, err := parseStrictOrderResponseJSON(rawJSON)
	if err != nil {
		return nil, err
	}
	return VerifyOrderResponseHistorical(root, order)
}

// VerifyOrderResponseJSONForDeposit is the recommended pre-deposit entry point for raw HTTP JSON.
func VerifyOrderResponseJSONForDeposit(
	root *CommitmentRootCert,
	rawJSON []byte,
	expected *ExpectedOrderTerms,
	now time.Time,
) (*VerifiedOrderCommitment, error) {
	order, err := parseStrictOrderResponseJSON(rawJSON)
	if err != nil {
		return nil, err
	}
	return VerifyOrderResponseForDeposit(root, order, expected, now)
}

var knownOuterFields = map[string]struct{}{
	"id":                       {},
	"quote_id":                 {},
	"format":                   {},
	"deposit_address":          {},
	"from":                     {},
	"to":                       {},
	"amount_in":                {},
	"to_address":               {},
	"refund_address":           {},
	"integrator_fee_bps":       {},
	"integrator_fee_recipient": {},
	"deposit_deadline":         {},
	"commitment":               {},
}

func checkExpectedTerms(expected *ExpectedOrderTerms, p *OrderCommitmentPayload) error {
	if expected.QuoteID != nil && *expected.QuoteID != p.QuoteID {
		return errors.New("expected trade term 'quote_id' mismatch")
	}
	if expected.OrderID != nil && *expected.OrderID != p.OrderID {
		return errors.New("expected trade term 'order_id' mismatch")
	}
	if expected.Format != p.Format {
		return errors.New("expected trade term 'format' mismatch")
	}
	if expected.From != p.From {
		return errors.New("expected trade term 'from' mismatch")
	}
	if expected.To != p.To {
		return errors.New("expected trade term 'to' mismatch")
	}
	if expected.AmountIn != p.AmountIn {
		return errors.New("expected trade term 'amount_in' mismatch")
	}
	if expected.ToAddress != p.ToAddress {
		return errors.New("expected trade term 'to_address' mismatch")
	}
	if !strPtrEqual(expected.RefundAddress, p.RefundAddress) {
		return errors.New("expected trade term 'refund_address' mismatch")
	}
	if !u16PtrEqual(expected.IntegratorFeeBps, p.IntegratorFeeBps) {
		return errors.New("expected trade term 'integrator_fee_bps' mismatch")
	}
	if !strPtrEqual(expected.IntegratorFeeRecipient, p.IntegratorFeeRecipient) {
		return errors.New("expected trade term 'integrator_fee_recipient' mismatch")
	}
	return nil
}

func checkOuterOrderFields(order *OrderResponse, p *OrderCommitmentPayload, forDeposit bool) error {
	if order.ID != p.OrderID {
		return errors.New("order response field 'id' mismatch")
	}
	if order.QuoteID != p.QuoteID {
		return errors.New("order response field 'quote_id' mismatch")
	}
	if order.Format != p.Format {
		return errors.New("order response field 'format' mismatch")
	}
	if order.DepositAddress != p.DepositAddress {
		return errors.New("order response field 'deposit_address' mismatch")
	}
	if order.From != p.From {
		return errors.New("order response field 'from' mismatch")
	}
	if order.To != p.To {
		return errors.New("order response field 'to' mismatch")
	}
	if order.AmountIn != p.AmountIn {
		return errors.New("order response field 'amount_in' mismatch")
	}
	if order.ToAddress != p.ToAddress {
		return errors.New("order response field 'to_address' mismatch")
	}
	if forDeposit || p.RefundAddress != nil {
		if !strPtrEqual(order.RefundAddress, p.RefundAddress) {
			return errors.New("order response field 'refund_address' mismatch")
		}
	}
	if !u16PtrEqual(order.IntegratorFeeBps, p.IntegratorFeeBps) {
		return errors.New("order response field 'integrator_fee_bps' mismatch")
	}
	if !strPtrEqual(order.IntegratorFeeRecipient, p.IntegratorFeeRecipient) {
		return errors.New("order response field 'integrator_fee_recipient' mismatch")
	}
	outerDeadline, err := ParseRFC3339Strict(order.DepositDeadline)
	if err != nil {
		return fmt.Errorf("invalid outer deposit_deadline: %w", err)
	}
	if !outerDeadline.Equal(p.DepositDeadline) {
		return errors.New("order response field 'deposit_deadline' mismatch")
	}
	return nil
}

func strPtrEqual(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func u16PtrEqual(a, b *uint16) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

// rejectLoneSurrogateEscapes scans raw JSON text before encoding/json decodes it,
// rejecting any unpaired \uD800..\uDFFF escape (encoding/json otherwise silently turns
// unpaired surrogates into U+FFFD).
func rejectLoneSurrogateEscapes(s string) error {
	if !utf8.ValidString(s) {
		return errors.New("JSON text is not valid UTF-8")
	}
	inString := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' {
			continue
		}
		i++
		if i >= len(s) {
			return errors.New("unterminated escape in JSON string")
		}
		if s[i] != 'u' {
			continue
		}
		if i+4 >= len(s) {
			return errors.New("truncated \\u escape in JSON string")
		}
		code, err := strconv.ParseUint(s[i+1:i+5], 16, 16)
		if err != nil {
			return errors.New("invalid \\u escape in JSON string")
		}
		i += 4
		switch {
		case code >= 0xd800 && code <= 0xdbff:
			// Must be immediately followed by \uDC00..\uDFFF
			if i+6 >= len(s) || s[i+1] != '\\' || s[i+2] != 'u' {
				return errors.New("unpaired high UTF-16 surrogate escape in JSON string")
			}
			low, err := strconv.ParseUint(s[i+3:i+7], 16, 16)
			if err != nil || low < 0xdc00 || low > 0xdfff {
				return errors.New("unpaired high UTF-16 surrogate escape in JSON string")
			}
			i += 6
		case code >= 0xdc00 && code <= 0xdfff:
			return errors.New("unpaired low UTF-16 surrogate escape in JSON string")
		}
	}
	return nil
}

func asciiLower(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

func parseStrictJSONValue(dec *json.Decoder, depth int, topLevelOuter bool) (any, error) {
	if depth > 32 {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		if topLevelOuter {
			return nil, errors.New("expected JSON object")
		}
		if num, isNum := tok.(json.Number); isNum {
			f, err := strconv.ParseFloat(num.String(), 64)
			if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
				return nil, errors.New("JSON number out of finite float64 range")
			}
		}
		return tok, nil
	}
	switch delim {
	case '{':
		m := make(map[string]any)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := kTok.(string)
			if !ok {
				return nil, errors.New("expected string key")
			}
			if _, dup := m[key]; dup {
				return nil, fmt.Errorf("duplicate JSON key %q", key)
			}
			if topLevelOuter {
				lower := asciiLower(key)
				if _, known := knownOuterFields[lower]; known && key != lower {
					return nil, fmt.Errorf("case-colliding outer JSON key %q", key)
				}
			}
			val, err := parseStrictJSONValue(dec, depth+1, false)
			if err != nil {
				return nil, err
			}
			m[key] = val
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if d, ok := endTok.(json.Delim); !ok || d != '}' {
			return nil, errors.New("expected closing '}'")
		}
		return m, nil
	case '[':
		if topLevelOuter {
			return nil, errors.New("expected JSON object, got array")
		}
		var arr []any
		for dec.More() {
			val, err := parseStrictJSONValue(dec, depth+1, false)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if d, ok := endTok.(json.Delim); !ok || d != ']' {
			return nil, errors.New("expected closing ']'")
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func parseStrictOrderResponseJSON(rawJSON []byte) (*OrderResponse, error) {
	if len(rawJSON) > MaxOrderJSONBytes {
		return nil, fmt.Errorf("order response JSON exceeds maximum %d bytes", MaxOrderJSONBytes)
	}
	s := string(rawJSON)
	if err := rejectLoneSurrogateEscapes(s); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	topAny, err := parseStrictJSONValue(dec, 0, true)
	if err != nil {
		return nil, fmt.Errorf("invalid order response JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing tokens after order response JSON")
	}
	obj, ok := topAny.(map[string]any)
	if !ok {
		return nil, errors.New("order response must be a JSON object")
	}

	reqStr := func(m map[string]any, key string) (string, error) {
		v, exists := m[key]
		if !exists {
			return "", fmt.Errorf("missing outer field %q", key)
		}
		str, ok := v.(string)
		if !ok {
			return "", fmt.Errorf("outer field %q must be a string", key)
		}
		return str, nil
	}

	id, err := reqStr(obj, "id")
	if err != nil {
		return nil, err
	}
	quoteID, err := reqStr(obj, "quote_id")
	if err != nil {
		return nil, err
	}
	format, err := reqStr(obj, "format")
	if err != nil {
		return nil, err
	}
	depositAddr, err := reqStr(obj, "deposit_address")
	if err != nil {
		return nil, err
	}
	from, err := reqStr(obj, "from")
	if err != nil {
		return nil, err
	}
	to, err := reqStr(obj, "to")
	if err != nil {
		return nil, err
	}
	amountIn, err := reqStr(obj, "amount_in")
	if err != nil {
		return nil, err
	}
	toAddr, err := reqStr(obj, "to_address")
	if err != nil {
		return nil, err
	}
	deadline, err := reqStr(obj, "deposit_deadline")
	if err != nil {
		return nil, err
	}

	var refundAddr *string
	if v, present := obj["refund_address"]; present && v != nil {
		str, ok := v.(string)
		if !ok {
			return nil, errors.New("outer field 'refund_address' must be string or null")
		}
		refundAddr = &str
	}
	var feeBps *uint16
	if v, present := obj["integrator_fee_bps"]; present && v != nil {
		u, err := parseStrictUint(v, "integrator_fee_bps", 0, 65535)
		if err != nil {
			return nil, err
		}
		b := uint16(u)
		feeBps = &b
	}
	var feeRecip *string
	if v, present := obj["integrator_fee_recipient"]; present && v != nil {
		str, ok := v.(string)
		if !ok {
			return nil, errors.New("outer field 'integrator_fee_recipient' must be string or null")
		}
		feeRecip = &str
	}

	var comm *OrderCommitment
	if v, present := obj["commitment"]; present && v != nil {
		cm, ok := v.(map[string]any)
		if !ok {
			return nil, errors.New("outer field 'commitment' must be object or null")
		}
		alg, err := reqStr(cm, "algorithm")
		if err != nil {
			return nil, err
		}
		chain, err := reqStr(cm, "certificate_chain")
		if err != nil {
			return nil, err
		}
		payload, err := reqStr(cm, "payload")
		if err != nil {
			return nil, err
		}
		sig, err := reqStr(cm, "signature")
		if err != nil {
			return nil, err
		}
		comm = &OrderCommitment{
			Algorithm:        alg,
			CertificateChain: chain,
			Payload:          payload,
			Signature:        sig,
		}
	}

	return &OrderResponse{
		ID:                     id,
		QuoteID:                quoteID,
		Format:                 format,
		DepositAddress:         depositAddr,
		From:                   from,
		To:                     to,
		AmountIn:               amountIn,
		ToAddress:              toAddr,
		RefundAddress:          refundAddr,
		IntegratorFeeBps:       feeBps,
		IntegratorFeeRecipient: feeRecip,
		DepositDeadline:        deadline,
		Commitment:             comm,
	}, nil
}

func parseStrictJSONObject(input string) (map[string]any, error) {
	if err := rejectLoneSurrogateEscapes(input); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(input))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("expected JSON object")
	}
	fields := make(map[string]any)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("expected string key")
		}
		if _, dup := fields[key]; dup {
			return nil, fmt.Errorf("duplicate JSON key %q", key)
		}
		valTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if d, isDelim := valTok.(json.Delim); isDelim {
			return nil, fmt.Errorf("unexpected nested JSON delimiter %q for key %q", d, key)
		}
		fields[key] = valTok
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, errors.New("expected closing '}'")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing tokens after JSON object")
	}
	return fields, nil
}

var allowedPayloadKeys = map[string]struct{}{
	"version":                  {},
	"order_id":                 {},
	"quote_id":                 {},
	"format":                   {},
	"deposit_address":          {},
	"from":                     {},
	"to":                       {},
	"amount_in":                {},
	"to_address":               {},
	"refund_address":           {},
	"integrator_fee_bps":       {},
	"integrator_fee_recipient": {},
	"deposit_deadline":         {},
	"signed_at":                {},
}

func parseStrictUint(v any, field string, minVal, maxVal uint64) (uint64, error) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("field %q must be an integer", field)
	}
	s := num.String()
	if len(s) == 0 || strings.ContainsAny(s, ".eE+-") {
		return 0, fmt.Errorf("field %q must be an integer token", field)
	}
	val, err := strconv.ParseUint(s, 10, 64)
	if err != nil || val < minVal || val > maxVal {
		return 0, fmt.Errorf("field %q out of range", field)
	}
	return val, nil
}

func parseAndValidatePayload(payloadJSON string, certNotBefore, certNotAfter time.Time) (*OrderCommitmentPayload, error) {
	fields, err := parseStrictJSONObject(payloadJSON)
	if err != nil {
		return nil, fmt.Errorf("invalid order commitment JSON payload: %w", err)
	}
	for k := range fields {
		if _, ok := allowedPayloadKeys[k]; !ok {
			return nil, fmt.Errorf("unknown field %q in order commitment payload", k)
		}
	}

	verRaw, ok := fields["version"]
	if !ok {
		return nil, errors.New("missing field 'version'")
	}
	ver, err := parseStrictUint(verRaw, "version", 0, 0xffffffff)
	if err != nil {
		return nil, err
	}
	if ver != OrderCommitmentVersion {
		return nil, fmt.Errorf("unsupported order commitment version %d", ver)
	}

	reqStr := func(key string) (string, error) {
		v, ok := fields[key]
		if !ok {
			return "", fmt.Errorf("missing field %q", key)
		}
		s, ok := v.(string)
		if !ok {
			return "", fmt.Errorf("field %q must be a string", key)
		}
		return s, nil
	}

	orderID, err := reqStr("order_id")
	if err != nil {
		return nil, err
	}
	if !isCanonicalLowercaseUUID(orderID) {
		return nil, fmt.Errorf("invalid UUID for 'order_id': %q", orderID)
	}
	quoteID, err := reqStr("quote_id")
	if err != nil {
		return nil, err
	}
	if !isCanonicalLowercaseUUID(quoteID) {
		return nil, fmt.Errorf("invalid UUID for 'quote_id': %q", quoteID)
	}
	format, err := reqStr("format")
	if err != nil {
		return nil, err
	}
	if format != "raw" && format != "formatted" {
		return nil, fmt.Errorf("invalid format %q", format)
	}

	depositAddress, err := reqStr("deposit_address")
	if err != nil || depositAddress == "" {
		return nil, errors.New("order commitment field 'deposit_address' must not be empty")
	}
	from, err := reqStr("from")
	if err != nil || from == "" {
		return nil, errors.New("order commitment field 'from' must not be empty")
	}
	to, err := reqStr("to")
	if err != nil || to == "" {
		return nil, errors.New("order commitment field 'to' must not be empty")
	}
	amountIn, err := reqStr("amount_in")
	if err != nil {
		return nil, err
	}
	if err := validateAmountIn(amountIn, format); err != nil {
		return nil, err
	}
	toAddress, err := reqStr("to_address")
	if err != nil || toAddress == "" {
		return nil, errors.New("order commitment field 'to_address' must not be empty")
	}

	var refundAddress *string
	if v, present := fields["refund_address"]; present && v != nil {
		s, ok := v.(string)
		if !ok || s == "" {
			return nil, errors.New("order commitment field 'refund_address' must be non-empty string or null")
		}
		refundAddress = &s
	}

	var feeBps *uint16
	if v, present := fields["integrator_fee_bps"]; present && v != nil {
		u, err := parseStrictUint(v, "integrator_fee_bps", 0, 65535)
		if err != nil {
			return nil, err
		}
		b := uint16(u)
		feeBps = &b
	}

	var feeRecipient *string
	if v, present := fields["integrator_fee_recipient"]; present && v != nil {
		s, ok := v.(string)
		if !ok {
			return nil, errors.New("field 'integrator_fee_recipient' must be string or null")
		}
		feeRecipient = &s
	}

	feeConsistent := (feeBps == nil && feeRecipient == nil) ||
		(feeBps != nil && *feeBps > 0 && feeRecipient != nil && *feeRecipient != "")
	if !feeConsistent {
		return nil, errors.New("integrator_fee_bps and integrator_fee_recipient must both be set (with bps > 0) or both be absent")
	}

	deadlineStr, err := reqStr("deposit_deadline")
	if err != nil {
		return nil, err
	}
	depositDeadline, err := ParseRFC3339Strict(deadlineStr)
	if err != nil {
		return nil, err
	}

	signedAtStr, err := reqStr("signed_at")
	if err != nil {
		return nil, err
	}
	signedAt, err := ParseRFC3339Strict(signedAtStr)
	if err != nil {
		return nil, err
	}
	if signedAt.Before(certNotBefore) || signedAt.After(certNotAfter) {
		return nil, errors.New("commitment signed_at is outside delegation cert validity window")
	}

	return &OrderCommitmentPayload{
		Version:                uint32(ver),
		OrderID:                orderID,
		QuoteID:                quoteID,
		Format:                 format,
		DepositAddress:         depositAddress,
		From:                   from,
		To:                     to,
		AmountIn:               amountIn,
		ToAddress:              toAddress,
		RefundAddress:          refundAddress,
		IntegratorFeeBps:       feeBps,
		IntegratorFeeRecipient: feeRecipient,
		DepositDeadline:        depositDeadline,
		SignedAt:               signedAt,
	}, nil
}

func isCanonicalLowercaseUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := range 36 {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validateAmountIn(amountIn, format string) error {
	valid := false
	switch format {
	case "raw":
		valid = len(amountIn) > 0 && amountIn[0] >= '1' && amountIn[0] <= '9' && allDigits(amountIn) &&
			(len(amountIn) < len(u256MaxDecimal) || (len(amountIn) == len(u256MaxDecimal) && amountIn <= u256MaxDecimal))
	case "formatted":
		whole, frac, hasDot := strings.Cut(amountIn, ".")
		if !hasDot || !strings.Contains(frac, ".") {
			wholeOK := len(whole) > 0 && (len(whole) == 1 || whole[0] != '0') && allDigits(whole)
			fracOK := !hasDot || (len(frac) > 0 && allDigits(frac))
			hasNonZero := strings.ContainsAny(amountIn, "123456789")
			valid = wholeOK && fracOK && hasNonZero
		}
	}
	if !valid {
		return fmt.Errorf("invalid order amount_in %q for format %q", amountIn, format)
	}
	return nil
}

// ParseRFC3339Strict parses an RFC 3339 timestamp per SPEC §6.1:
// ASCII digits, uppercase T/Z, 1..=9 optional fractional digits, year in 0001..=9999 before and after UTC conversion.
func ParseRFC3339Strict(s string) (time.Time, error) {
	if len(s) < 20 || s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' {
		return time.Time{}, fmt.Errorf("invalid RFC 3339 timestamp %q", s)
	}
	if !allDigits(s[0:4]) || !allDigits(s[5:7]) || !allDigits(s[8:10]) ||
		!allDigits(s[11:13]) || !allDigits(s[14:16]) || !allDigits(s[17:19]) {
		return time.Time{}, fmt.Errorf("invalid RFC 3339 timestamp %q", s)
	}
	year := must4(s[0:4])
	month := must2(s[5:7])
	day := must2(s[8:10])
	hour := must2(s[11:13])
	minute := must2(s[14:16])
	second := must2(s[17:19])

	pos := 19
	nsec := 0
	if pos < len(s) && s[pos] == '.' {
		pos++
		fracStart := pos
		for pos < len(s) && s[pos] >= '0' && s[pos] <= '9' {
			pos++
		}
		fracLen := pos - fracStart
		if fracLen == 0 || fracLen > 9 {
			return time.Time{}, fmt.Errorf("invalid RFC 3339 fractional seconds in %q", s)
		}
		scale := 100_000_000
		for i := fracStart; i < pos; i++ {
			nsec += int(s[i]-'0') * scale
			scale /= 10
		}
	}

	var offsetSecs int
	if pos < len(s) && s[pos] == 'Z' && pos+1 == len(s) {
		offsetSecs = 0
	} else if pos+6 == len(s) && (s[pos] == '+' || s[pos] == '-') && s[pos+3] == ':' &&
		allDigits(s[pos+1:pos+3]) && allDigits(s[pos+4:pos+6]) {
		oh := must2(s[pos+1 : pos+3])
		om := must2(s[pos+4 : pos+6])
		if oh > 23 || om > 59 {
			return time.Time{}, fmt.Errorf("invalid RFC 3339 offset in %q", s)
		}
		offsetSecs = oh*3600 + om*60
		if s[pos] == '-' {
			offsetSecs = -offsetSecs
		}
	} else {
		return time.Time{}, fmt.Errorf("invalid RFC 3339 timezone in %q", s)
	}

	t, err := buildStrictUTC(year, month, day, hour, minute, second, nsec)
	if err != nil {
		return time.Time{}, err
	}
	utc := t.Add(-time.Duration(offsetSecs) * time.Second).UTC()
	if utc.Year() < 1 || utc.Year() > 9999 {
		return time.Time{}, fmt.Errorf("RFC 3339 UTC year %d outside 0001..=9999", utc.Year())
	}
	return utc, nil
}

// EpochNanosString returns the exact UTC Unix nanosecond timestamp as a decimal string
// (using math/big so years 0001..9999 never overflow int64!).
func EpochNanosString(t time.Time) string {
	u := t.UTC()
	secs := big.NewInt(u.Unix())
	secs.Mul(secs, big.NewInt(1_000_000_000))
	secs.Add(secs, big.NewInt(int64(u.Nanosecond())))
	return secs.String()
}

// FormatRFC3339AutoSi matches chrono's AutoSi (0, 3, 6, or 9 fractional digits) in UTC.
func FormatRFC3339AutoSi(t time.Time) string {
	u := t.UTC()
	base := u.Format("2006-01-02T15:04:05")
	ns := u.Nanosecond()
	if ns == 0 {
		return base + "Z"
	}
	frac := fmt.Sprintf("%09d", ns)
	trimmed := strings.TrimRight(frac, "0")
	switch {
	case len(trimmed) <= 3:
		return base + "." + frac[:3] + "Z"
	case len(trimmed) <= 6:
		return base + "." + frac[:6] + "Z"
	default:
		return base + "." + frac + "Z"
	}
}
