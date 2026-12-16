package verifier

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	MLDSA65OID       = "2.16.840.1.101.3.4.3.18"
	RootCACommonName = "Rift Order Commitment Root"
	SignerSANDNS     = "order-commitment-signer.rift.internal"
	MLDSA65PubKeyLen = 1952
	MLDSA65SigLen    = 3309
	MaxCertChainLen  = 4
	MaxCertTTL       = 48 * time.Hour
	MaxCertDERBytes  = 16 * 1024
	MaxChainPEMBytes = 128 * 1024

	oidBasicConstraints       = "2.5.29.19"
	oidKeyUsage               = "2.5.29.15"
	oidSubjectAltName         = "2.5.29.17"
	oidSubjectKeyIdentifier   = "2.5.29.14"
	oidAuthorityKeyIdentifier = "2.5.29.35"

	pemBegin = "-----BEGIN CERTIFICATE-----"
	pemEnd   = "-----END CERTIFICATE-----"

	kuDigitalSignature  = 0
	kuContentCommitment = 1
	kuKeyEncipherment   = 2
	kuDataEncipherment  = 3
	kuKeyAgreement      = 4
	kuKeyCertSign       = 5
	kuEncipherOnly      = 7
	kuDecipherOnly      = 8
)

var forbiddenMLDSAKUBits = [...]int{
	kuKeyEncipherment,
	kuDataEncipherment,
	kuKeyAgreement,
	kuEncipherOnly,
	kuDecipherOnly,
}

type parsedExtensions struct {
	hasBC       bool
	bcCritical  bool
	bcCA        bool
	bcPathLen   *int
	hasKU       bool
	kuHasBit    func(int) bool
	hasSAN      bool
	sanDNSNames []string
	hasSKI      bool
	ski         []byte
	hasAKI      bool
	aki         []byte
}

type parsedCert struct {
	tbsRaw     []byte
	issuerRaw  []byte
	subjectRaw []byte
	pubKey     *mldsa.PublicKey
	pubKeyRaw  []byte
	sigRaw     []byte
	notBefore  time.Time
	notAfter   time.Time
	exts       parsedExtensions
}

func computeSHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func computeKeyID(rawPubKey []byte) string {
	sum := sha256.Sum256(rawPubKey)
	return hex.EncodeToString(sum[:8])
}

func computeSKI(rawPubKey []byte) [20]byte {
	return sha1.Sum(rawPubKey)
}

func trimASCIIWS(s string) string {
	return strings.Trim(s, " \t\r\n")
}

func trimLeftASCIIWS(s string) string {
	return strings.TrimLeft(s, " \t\r\n")
}

func decodeCanonicalBase64(encoded, field string) ([]byte, error) {
	if len(encoded)%4 != 0 {
		return nil, fmt.Errorf("invalid base64 for %s: length must be a multiple of 4", field)
	}
	for i := range len(encoded) {
		c := encoded[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=') {
			return nil, fmt.Errorf("invalid base64 character in %s", field)
		}
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 for %s: %w", field, err)
	}
	if base64.StdEncoding.EncodeToString(raw) != encoded {
		return nil, fmt.Errorf("non-canonical base64 encoding for %s", field)
	}
	return raw, nil
}

func decodeStrictPEMDer(pemStr string) ([]byte, error) {
	if len(pemStr) > MaxCertDERBytes*2 {
		return nil, errors.New("PEM certificate exceeds maximum allowed size")
	}
	trimmed := trimASCIIWS(pemStr)
	if !strings.HasPrefix(trimmed, pemBegin) {
		return nil, errors.New("expected a single PEM CERTIFICATE block")
	}
	rest := trimmed[len(pemBegin):]
	switch {
	case strings.HasPrefix(rest, "\r\n"):
		rest = rest[2:]
	case strings.HasPrefix(rest, "\n"):
		rest = rest[1:]
	default:
		return nil, errors.New("PEM BEGIN header must be followed by a newline")
	}
	if !strings.HasSuffix(rest, pemEnd) {
		return nil, errors.New("expected a single PEM CERTIFICATE block")
	}
	rest = rest[:len(rest)-len(pemEnd)]
	if !strings.HasSuffix(rest, "\n") {
		return nil, errors.New("PEM END footer must be preceded by a newline")
	}
	rest = rest[:len(rest)-1]
	if len(rest) == 0 {
		return nil, errors.New("empty PEM CERTIFICATE body")
	}

	var b64 strings.Builder
	for line := range strings.SplitSeq(rest, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if len(line) == 0 || strings.ContainsRune(line, '\r') {
			return nil, errors.New("invalid line ending or blank line inside PEM CERTIFICATE body")
		}
		b64.WriteString(line)
	}
	der, err := decodeCanonicalBase64(b64.String(), "certificate")
	if err != nil {
		return nil, err
	}
	if len(der) > MaxCertDERBytes {
		return nil, fmt.Errorf("certificate DER exceeds maximum %d bytes", MaxCertDERBytes)
	}
	return der, nil
}

func decodeStrictPEMChain(pemStr string) ([][]byte, error) {
	if len(pemStr) > MaxChainPEMBytes {
		return nil, fmt.Errorf("certificate_chain exceeds maximum %d bytes", MaxChainPEMBytes)
	}
	rest := trimASCIIWS(pemStr)
	if len(rest) == 0 {
		return nil, errors.New("certificate_chain must not be empty")
	}
	var ders [][]byte
	for len(rest) > 0 {
		if !strings.HasPrefix(rest, pemBegin) {
			return nil, errors.New("certificate_chain must contain only PEM CERTIFICATE blocks")
		}
		endPos := strings.Index(rest, pemEnd)
		if endPos < 0 {
			return nil, errors.New("unterminated PEM CERTIFICATE block in certificate_chain")
		}
		blockEnd := endPos + len(pemEnd)
		if len(ders) >= MaxCertChainLen {
			return nil, fmt.Errorf("certificate_chain exceeds maximum length %d", MaxCertChainLen)
		}
		after := rest[blockEnd:]
		if len(after) > 0 && after[0] != ' ' && after[0] != '\t' && after[0] != '\r' && after[0] != '\n' {
			return nil, errors.New("trailing garbage after PEM END footer")
		}
		der, err := decodeStrictPEMDer(rest[:blockEnd])
		if err != nil {
			return nil, err
		}
		ders = append(ders, der)
		rest = trimLeftASCIIWS(after)
	}
	return ders, nil
}

func checkMLDSA65Alg(el derElement, field string) error {
	if el.tag != tagSequence {
		return fmt.Errorf("%s: expected AlgorithmIdentifier SEQUENCE", field)
	}
	children, err := readChildren(el)
	if err != nil {
		return err
	}
	if len(children) != 1 {
		return fmt.Errorf("%s must be RFC 9881 ML-DSA-65 with absent parameters", field)
	}
	oid, err := parseDerOID(children[0])
	if err != nil {
		return err
	}
	if oid != MLDSA65OID {
		return fmt.Errorf("%s must be RFC 9881 ML-DSA-65 (%s), got %s", field, MLDSA65OID, oid)
	}
	return nil
}

func parseBasicConstraintsExt(raw []byte) (ca bool, pathLen *int, err error) {
	seq, err := parseExactDerElement(raw, tagSequence)
	if err != nil {
		return false, nil, err
	}
	children, err := readChildren(seq)
	if err != nil {
		return false, nil, err
	}
	idx := 0
	if idx < len(children) && children[idx].tag == tagBoolean {
		v, err := parseDerBoolean(children[idx])
		if err != nil {
			return false, nil, err
		}
		if !v {
			return false, nil, errors.New("BasicConstraints: non-canonical explicit cA=FALSE")
		}
		ca = true
		idx++
	}
	if idx < len(children) && children[idx].tag == tagInteger {
		pl, err := parseDerNonNegativeSmallInt(children[idx], 255)
		if err != nil {
			return false, nil, err
		}
		pathLen = &pl
		idx++
	}
	if idx != len(children) {
		return false, nil, errors.New("BasicConstraints: unexpected trailing element")
	}
	if !ca && pathLen != nil {
		return false, nil, errors.New("BasicConstraints: pathLenConstraint forbidden when cA=false")
	}
	return ca, pathLen, nil
}

func parseKeyUsageExt(raw []byte) (func(int) bool, error) {
	el, err := parseExactDerElement(raw, tagBitString)
	if err != nil {
		return nil, err
	}
	unused, data, err := parseDerBitString(el)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errors.New("KeyUsage must not be empty")
	}
	if (data[len(data)-1] & byte(1<<unused)) == 0 {
		return nil, errors.New("KeyUsage: non-canonical DER bit string (trailing zero bit)")
	}
	totalBits := len(data)*8 - int(unused)
	if totalBits > 9 {
		return nil, errors.New("KeyUsage contains undefined bits beyond bit 8")
	}
	copied := append([]byte(nil), data...)
	hasBit := func(bit int) bool {
		if bit < 0 || bit >= totalBits {
			return false
		}
		return (copied[bit>>3] & byte(0x80>>(bit&7))) != 0
	}
	for _, forbidden := range forbiddenMLDSAKUBits {
		if hasBit(forbidden) {
			return nil, errors.New("KeyUsage sets a bit prohibited for ML-DSA by RFC 9881 §5")
		}
	}
	return hasBit, nil
}

func parseSANExt(raw []byte) ([]string, error) {
	seq, err := parseExactDerElement(raw, tagSequence)
	if err != nil {
		return nil, err
	}
	children, err := readChildren(seq)
	if err != nil {
		return nil, err
	}
	if len(children) == 0 {
		return nil, errors.New("SubjectAltName must not be empty")
	}
	var dns []string
	for _, gn := range children {
		switch gn.tag {
		case 0x82:
			s, err := parseDerIA5String(gn)
			if err != nil {
				return nil, err
			}
			dns = append(dns, s)
		case 0xa0, 0x81, 0xa3, 0xa4, 0xa5, 0x86, 0x87, 0x88:
			if err := validateCanonicalDerTree(gn, 0); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("SubjectAltName: unexpected GeneralName tag 0x%02x", gn.tag)
		}
	}
	return dns, nil
}

func parseSKIExt(raw []byte) ([]byte, error) {
	el, err := parseExactDerElement(raw, tagOctetString)
	if err != nil {
		return nil, err
	}
	if len(el.value) == 0 {
		return nil, errors.New("SubjectKeyIdentifier must not be empty")
	}
	return append([]byte(nil), el.value...), nil
}

func parseAKIExt(raw []byte) (bool, []byte, error) {
	seq, err := parseExactDerElement(raw, tagSequence)
	if err != nil {
		return false, nil, err
	}
	children, err := readChildren(seq)
	if err != nil {
		return false, nil, err
	}
	var hasKeyID, hasIssuer, hasSerial bool
	var keyID []byte
	lastOrder := -1
	for _, child := range children {
		switch child.tag {
		case 0x80:
			if lastOrder >= 0 {
				return false, nil, errors.New("AuthorityKeyIdentifier: duplicate/out-of-order keyIdentifier")
			}
			if len(child.value) == 0 {
				return false, nil, errors.New("AuthorityKeyIdentifier keyIdentifier must not be empty")
			}
			lastOrder = 0
			hasKeyID = true
			keyID = append([]byte(nil), child.value...)
		case 0xa1:
			if lastOrder >= 1 {
				return false, nil, errors.New("AuthorityKeyIdentifier: duplicate/out-of-order issuer")
			}
			lastOrder = 1
			hasIssuer = true
			if err := validateCanonicalDerTree(child, 0); err != nil {
				return false, nil, err
			}
		case 0x82:
			if lastOrder >= 2 {
				return false, nil, errors.New("AuthorityKeyIdentifier: duplicate/out-of-order serial")
			}
			if err := validateDerIntegerBytes(child.value); err != nil {
				return false, nil, err
			}
			lastOrder = 2
			hasSerial = true
		default:
			return false, nil, fmt.Errorf("AuthorityKeyIdentifier: unexpected tag 0x%02x", child.tag)
		}
	}
	if hasIssuer != hasSerial {
		return false, nil, errors.New("AuthorityKeyIdentifier: issuer and serial must both be present or both be absent")
	}
	return hasKeyID, keyID, nil
}

func parseExtensions(extWrapper derElement) (parsedExtensions, error) {
	var parsed parsedExtensions
	wChildren, err := readChildren(extWrapper)
	if err != nil {
		return parsed, err
	}
	if len(wChildren) != 1 || wChildren[0].tag != tagSequence {
		return parsed, errors.New("X.509 extensions wrapper must contain a single SEQUENCE")
	}
	exts, err := readChildren(wChildren[0])
	if err != nil {
		return parsed, err
	}
	if len(exts) == 0 {
		return parsed, errors.New("X.509 extensions SEQUENCE must not be empty")
	}
	seen := make(map[string]struct{}, len(exts))
	for _, extEl := range exts {
		if extEl.tag != tagSequence {
			return parsed, errors.New("X.509 extension must be a SEQUENCE")
		}
		fields, err := readChildren(extEl)
		if err != nil {
			return parsed, err
		}
		if len(fields) < 2 || len(fields) > 3 {
			return parsed, errors.New("X.509 extension must have 2 or 3 fields")
		}
		oid, err := parseDerOID(fields[0])
		if err != nil {
			return parsed, err
		}
		if _, dup := seen[oid]; dup {
			return parsed, fmt.Errorf("duplicate X.509 extension %s", oid)
		}
		seen[oid] = struct{}{}

		critical := false
		valIdx := 1
		if len(fields) == 3 {
			c, err := parseDerBoolean(fields[1])
			if err != nil {
				return parsed, err
			}
			if !c {
				return parsed, fmt.Errorf("extension %s: non-canonical explicit critical=FALSE", oid)
			}
			critical = true
			valIdx = 2
		}
		if fields[valIdx].tag != tagOctetString {
			return parsed, fmt.Errorf("extension %s: extnValue must be OCTET STRING", oid)
		}
		extnValue := fields[valIdx].value

		switch oid {
		case oidBasicConstraints:
			ca, pl, err := parseBasicConstraintsExt(extnValue)
			if err != nil {
				return parsed, err
			}
			parsed.hasBC = true
			parsed.bcCritical = critical
			parsed.bcCA = ca
			parsed.bcPathLen = pl
		case oidKeyUsage:
			kuFn, err := parseKeyUsageExt(extnValue)
			if err != nil {
				return parsed, err
			}
			parsed.hasKU = true
			parsed.kuHasBit = kuFn
		case oidSubjectAltName:
			names, err := parseSANExt(extnValue)
			if err != nil {
				return parsed, err
			}
			parsed.hasSAN = true
			parsed.sanDNSNames = names
		case oidSubjectKeyIdentifier:
			if critical {
				return parsed, errors.New("SubjectKeyIdentifier must be non-critical (RFC 5280 §4.2.1.2)")
			}
			ski, err := parseSKIExt(extnValue)
			if err != nil {
				return parsed, err
			}
			parsed.hasSKI = true
			parsed.ski = ski
		case oidAuthorityKeyIdentifier:
			if critical {
				return parsed, errors.New("AuthorityKeyIdentifier must be non-critical (RFC 5280 §4.2.1.1)")
			}
			hasAKI, aki, err := parseAKIExt(extnValue)
			if err != nil {
				return parsed, err
			}
			parsed.hasAKI = hasAKI
			parsed.aki = aki
		default:
			if critical {
				return parsed, fmt.Errorf("unrecognized critical X.509 extension %s", oid)
			}
		}
	}
	return parsed, nil
}

func parseStrictDerCert(der []byte) (*parsedCert, error) {
	if len(der) > MaxCertDERBytes {
		return nil, fmt.Errorf("certificate DER exceeds maximum %d bytes", MaxCertDERBytes)
	}
	certSeq, err := parseExactDerElement(der, tagSequence)
	if err != nil {
		return nil, err
	}
	top, err := readChildren(certSeq)
	if err != nil {
		return nil, err
	}
	if len(top) != 3 {
		return nil, errors.New("X.509 Certificate must contain 3 fields")
	}
	tbsEl, sigAlgEl, sigValEl := top[0], top[1], top[2]
	if tbsEl.tag != tagSequence {
		return nil, errors.New("TBSCertificate must be a SEQUENCE")
	}
	if err := checkMLDSA65Alg(sigAlgEl, "signatureAlgorithm"); err != nil {
		return nil, err
	}
	sigUnused, sigRaw, err := parseDerBitString(sigValEl)
	if err != nil {
		return nil, err
	}
	if sigUnused != 0 || len(sigRaw) != MLDSA65SigLen {
		return nil, errors.New("invalid ML-DSA-65 certificate signature bit string")
	}

	tbsFields, err := readChildren(tbsEl)
	if err != nil {
		return nil, err
	}
	idx := 0
	if idx >= len(tbsFields) || tbsFields[idx].tag != 0xa0 {
		return nil, errors.New("X.509 certificate must be v3")
	}
	verChildren, err := readChildren(tbsFields[idx])
	if err != nil || len(verChildren) != 1 {
		return nil, errors.New("invalid X.509 version wrapper")
	}
	ver, err := parseDerNonNegativeSmallInt(verChildren[0], 255)
	if err != nil || ver != 2 {
		return nil, errors.New("X.509 certificate must be v3")
	}
	idx++

	if idx >= len(tbsFields) {
		return nil, errors.New("missing serialNumber")
	}
	if err := validatePositiveSerial(tbsFields[idx]); err != nil {
		return nil, err
	}
	idx++

	if idx >= len(tbsFields) {
		return nil, errors.New("missing tbsCertificate.signature")
	}
	if err := checkMLDSA65Alg(tbsFields[idx], "tbsCertificate.signature"); err != nil {
		return nil, err
	}
	idx++

	if idx >= len(tbsFields) || tbsFields[idx].tag != tagSequence {
		return nil, errors.New("invalid issuer")
	}
	issuerEl := tbsFields[idx]
	if err := validateX500Name(issuerEl); err != nil {
		return nil, err
	}
	idx++

	if idx >= len(tbsFields) || tbsFields[idx].tag != tagSequence {
		return nil, errors.New("invalid validity")
	}
	valChildren, err := readChildren(tbsFields[idx])
	if err != nil || len(valChildren) != 2 {
		return nil, errors.New("validity must contain 2 timestamps")
	}
	notBefore, err := parseDerTimeStrict(valChildren[0])
	if err != nil {
		return nil, err
	}
	notAfter, err := parseDerTimeStrict(valChildren[1])
	if err != nil {
		return nil, err
	}
	if !notBefore.Before(notAfter) {
		return nil, errors.New("invalid certificate validity window (notBefore >= notAfter)")
	}
	idx++

	if idx >= len(tbsFields) || tbsFields[idx].tag != tagSequence {
		return nil, errors.New("invalid subject")
	}
	subjectEl := tbsFields[idx]
	if err := validateX500Name(subjectEl); err != nil {
		return nil, err
	}
	idx++

	if idx >= len(tbsFields) || tbsFields[idx].tag != tagSequence {
		return nil, errors.New("invalid subjectPublicKeyInfo")
	}
	spkiChildren, err := readChildren(tbsFields[idx])
	if err != nil || len(spkiChildren) != 2 {
		return nil, errors.New("subjectPublicKeyInfo must have 2 fields")
	}
	if err := checkMLDSA65Alg(spkiChildren[0], "subjectPublicKeyInfo.algorithm"); err != nil {
		return nil, err
	}
	pkUnused, pkRaw, err := parseDerBitString(spkiChildren[1])
	if err != nil {
		return nil, err
	}
	if pkUnused != 0 || len(pkRaw) != MLDSA65PubKeyLen {
		return nil, errors.New("invalid ML-DSA-65 subjectPublicKey bit string")
	}
	pubKey, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pkRaw)
	if err != nil {
		return nil, fmt.Errorf("mldsa.NewPublicKey: %w", err)
	}
	idx++

	// RFC 5280 §4.1.2.8: issuerUniqueID [1] and subjectUniqueID [2] are forbidden.
	var exts parsedExtensions
	if idx < len(tbsFields) && tbsFields[idx].tag == 0xa3 {
		exts, err = parseExtensions(tbsFields[idx])
		if err != nil {
			return nil, err
		}
		idx++
	}
	if idx != len(tbsFields) {
		return nil, errors.New("unexpected or forbidden trailing field in TBSCertificate")
	}

	return &parsedCert{
		tbsRaw:     tbsEl.raw,
		issuerRaw:  issuerEl.raw,
		subjectRaw: subjectEl.raw,
		pubKey:     pubKey,
		pubKeyRaw:  append([]byte(nil), pkRaw...),
		sigRaw:     append([]byte(nil), sigRaw...),
		notBefore:  notBefore,
		notAfter:   notAfter,
		exts:       exts,
	}, nil
}

func parseAndValidateRootDer(der []byte, pemStr string) (*CommitmentRootCert, error) {
	cert, err := parseStrictDerCert(der)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(cert.issuerRaw, cert.subjectRaw) {
		return nil, errors.New("root CA certificate must be self-issued")
	}
	if !cert.exts.hasBC || !cert.exts.bcCritical || !cert.exts.bcCA {
		return nil, errors.New("root CA certificate must set critical BasicConstraints CA=true")
	}
	if !cert.exts.hasKU || !cert.exts.kuHasBit(kuKeyCertSign) {
		return nil, errors.New("root CA certificate must include KeyUsage keyCertSign")
	}
	expectedSKI := computeSKI(cert.pubKeyRaw)
	if cert.exts.hasSKI && !bytes.Equal(cert.exts.ski, expectedSKI[:]) {
		return nil, errors.New("root CA SubjectKeyIdentifier does not match public key")
	}
	if err := mldsa.Verify(cert.pubKey, cert.tbsRaw, cert.sigRaw, nil); err != nil {
		return nil, fmt.Errorf("invalid root CA ML-DSA-65 signature: %w", err)
	}

	derCopy := append([]byte(nil), der...)
	return &CommitmentRootCert{
		pem:               pemStr,
		der:               derCopy,
		derSHA256:         computeSHA256Hex(derCopy),
		subjectDer:        append([]byte(nil), cert.subjectRaw...),
		publicKey:         cert.pubKey,
		publicKeyRaw:      cert.pubKeyRaw,
		keyID:             computeKeyID(cert.pubKeyRaw),
		ski:               expectedSKI,
		skiHex:            hex.EncodeToString(expectedSKI[:]),
		notBefore:         cert.notBefore,
		notAfter:          cert.notAfter,
		pathLenConstraint: cert.exts.bcPathLen,
	}, nil
}

func verifyCertificateChainInternal(root *CommitmentRootCert, chainPEM string) (*VerifiedDelegationCert, error) {
	ders, err := decodeStrictPEMChain(chainPEM)
	if err != nil {
		return nil, err
	}
	certs := make([]*parsedCert, len(ders))
	for i, der := range ders {
		c, err := parseStrictDerCert(der)
		if err != nil {
			return nil, err
		}
		certs[i] = c
	}

	parentSubjectDer := root.subjectDer
	parentPK := root.publicKey
	parentSKI := root.ski
	parentNotBefore := root.notBefore
	parentNotAfter := root.notAfter
	var remainingPathLen *int
	if root.pathLenConstraint != nil {
		v := *root.pathLenConstraint
		remainingPathLen = &v
	}
	seenPubkeys := [][]byte{root.publicKeyRaw}
	hasSeenPubkey := func(pk []byte) bool {
		for _, k := range seenPubkeys {
			if bytes.Equal(k, pk) {
				return true
			}
		}
		return false
	}

	for i := len(certs) - 1; i >= 1; i-- {
		cert := certs[i]
		if remainingPathLen != nil && *remainingPathLen == 0 {
			return nil, errors.New("intermediate certificate exceeds BasicConstraints pathLenConstraint")
		}
		if hasSeenPubkey(cert.pubKeyRaw) {
			return nil, errors.New("certificate chain reuses an ancestor public key")
		}
		if !bytes.Equal(cert.issuerRaw, parentSubjectDer) {
			return nil, errors.New("intermediate certificate issuer does not match parent subject")
		}
		if cert.notBefore.Before(parentNotBefore) || cert.notAfter.After(parentNotAfter) {
			return nil, errors.New("intermediate certificate validity exceeds parent window")
		}
		if !cert.exts.hasBC || !cert.exts.bcCritical || !cert.exts.bcCA {
			return nil, errors.New("intermediate certificate must set critical BasicConstraints CA=true")
		}
		if !cert.exts.hasKU || !cert.exts.kuHasBit(kuKeyCertSign) {
			return nil, errors.New("intermediate certificate must include KeyUsage keyCertSign")
		}
		if cert.exts.hasAKI && !bytes.Equal(cert.exts.aki, parentSKI[:]) {
			return nil, errors.New("intermediate AuthorityKeyIdentifier does not match parent SKI")
		}
		if err := mldsa.Verify(parentPK, cert.tbsRaw, cert.sigRaw, nil); err != nil {
			return nil, fmt.Errorf("invalid intermediate ML-DSA-65 signature: %w", err)
		}
		ski := computeSKI(cert.pubKeyRaw)
		if cert.exts.hasSKI && !bytes.Equal(cert.exts.ski, ski[:]) {
			return nil, errors.New("intermediate SubjectKeyIdentifier does not match public key")
		}

		var decremented *int
		if remainingPathLen != nil {
			d := *remainingPathLen - 1
			decremented = &d
		}
		switch {
		case decremented != nil && cert.exts.bcPathLen != nil:
			m := min(*decremented, *cert.exts.bcPathLen)
			remainingPathLen = &m
		case decremented != nil:
			remainingPathLen = decremented
		case cert.exts.bcPathLen != nil:
			c := *cert.exts.bcPathLen
			remainingPathLen = &c
		default:
			remainingPathLen = nil
		}

		seenPubkeys = append(seenPubkeys, cert.pubKeyRaw)
		parentSubjectDer = cert.subjectRaw
		parentPK = cert.pubKey
		parentSKI = ski
		parentNotBefore = cert.notBefore
		parentNotAfter = cert.notAfter
	}

	leaf := certs[0]
	if hasSeenPubkey(leaf.pubKeyRaw) {
		return nil, errors.New("certificate chain reuses an ancestor public key")
	}
	if !bytes.Equal(leaf.issuerRaw, parentSubjectDer) {
		return nil, errors.New("leaf certificate issuer does not match parent subject")
	}
	if leaf.notBefore.Before(parentNotBefore) || leaf.notAfter.After(parentNotAfter) {
		return nil, errors.New("leaf certificate validity exceeds parent window")
	}
	if leaf.notAfter.Sub(leaf.notBefore) > MaxCertTTL {
		return nil, errors.New("leaf delegation certificate TTL exceeds maximum 48h")
	}
	if !leaf.exts.hasBC || leaf.exts.bcCA {
		return nil, errors.New("leaf certificate must set BasicConstraints CA=false")
	}
	if !leaf.exts.hasKU || !leaf.exts.kuHasBit(kuDigitalSignature) || !leaf.exts.kuHasBit(kuContentCommitment) || leaf.exts.kuHasBit(kuKeyCertSign) {
		return nil, errors.New("leaf certificate must allow digitalSignature + contentCommitment and forbid keyCertSign")
	}
	if !leaf.exts.hasSAN {
		return nil, errors.New("leaf certificate is missing SubjectAltName")
	}
	hasExpectedSAN := false
	for _, dns := range leaf.exts.sanDNSNames {
		if dns == SignerSANDNS {
			hasExpectedSAN = true
			break
		}
	}
	if !hasExpectedSAN {
		return nil, fmt.Errorf("leaf SubjectAltName must include DNS:%s", SignerSANDNS)
	}
	if !leaf.exts.hasAKI || !bytes.Equal(leaf.exts.aki, parentSKI[:]) {
		return nil, errors.New("leaf AuthorityKeyIdentifier does not match parent SKI")
	}
	leafSKI := computeSKI(leaf.pubKeyRaw)
	if leaf.exts.hasSKI && !bytes.Equal(leaf.exts.ski, leafSKI[:]) {
		return nil, errors.New("leaf SubjectKeyIdentifier does not match public key")
	}
	if err := mldsa.Verify(parentPK, leaf.tbsRaw, leaf.sigRaw, nil); err != nil {
		return nil, fmt.Errorf("invalid delegation cert ML-DSA-65 signature: %w", err)
	}

	return &VerifiedDelegationCert{
		SignerPublicKey:       leaf.pubKey,
		SignerPublicKeyRaw:    leaf.pubKeyRaw,
		SignerKeyID:           computeKeyID(leaf.pubKeyRaw),
		SignerPublicKeySHA256: computeSHA256Hex(leaf.pubKeyRaw),
		SANDNS:                SignerSANDNS,
		NotBefore:             leaf.notBefore,
		NotAfter:              leaf.notAfter,
	}, nil
}
