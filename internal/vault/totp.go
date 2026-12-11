package vault

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Pure-Go RFC 6238 TOTP. Secrets may be raw Base32 (spaces, dashes and
// lowercase tolerated, padding optional) or an otpauth://totp/ URI with
// secret, digits (default 6), period (default 30) and algorithm
// (SHA1/SHA256/SHA512, default SHA1) parameters.

type totpParams struct {
	key     []byte
	digits  int
	period  int
	alg     string
	hashFn  func() hash.Hash
	secretB string // normalized Base32 of the decoded key (for redaction)
}

func (p totpParams) hash() hash.Hash { return p.hashFn() }

func parseTOTPSecret(secret string) (totpParams, error) {
	var p totpParams
	s := strings.TrimSpace(secret)
	if s == "" {
		return p, fmt.Errorf("TOTP secret is empty")
	}
	p.digits = 6
	p.period = 30
	p.alg = "SHA1"

	rawSecret := s
	if strings.HasPrefix(strings.ToLower(s), "otpauth://") {
		u, err := url.Parse(s)
		if err != nil {
			return p, fmt.Errorf("invalid otpauth URI")
		}
		if !strings.EqualFold(u.Host, "totp") {
			return p, fmt.Errorf("otpauth URI is not a totp URI")
		}
		q, qerr := url.ParseQuery(u.RawQuery)
		if qerr != nil {
			return p, fmt.Errorf("invalid otpauth URI")
		}
		rawSecret = q.Get("secret")
		if strings.TrimSpace(rawSecret) == "" {
			return p, fmt.Errorf("otpauth URI has no secret")
		}
		if v := strings.TrimSpace(q.Get("digits")); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 6 || n > 10 {
				return p, fmt.Errorf("otpauth URI has an invalid digits value")
			}
			p.digits = n
		}
		if v := strings.TrimSpace(q.Get("period")); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 86400 {
				return p, fmt.Errorf("otpauth URI has an invalid period value")
			}
			p.period = n
		}
		if v := strings.TrimSpace(q.Get("algorithm")); v != "" {
			alg := strings.ToUpper(strings.NewReplacer("-", "", "_", "", " ", "").Replace(v))
			switch alg {
			case "SHA1", "SHA256", "SHA512":
				p.alg = alg
			default:
				return p, fmt.Errorf("unsupported TOTP algorithm")
			}
		}
	}

	// Tolerate spaces, dashes, tabs and lowercase in raw Base32 secrets.
	norm := strings.Map(func(r rune) rune {
		switch {
		case r == ' ' || r == '-' || r == '\t' || r == '\n' || r == '\r':
			return -1
		default:
			return r
		}
	}, rawSecret)
	norm = strings.ToUpper(strings.Trim(norm, "="))
	if norm == "" {
		return p, fmt.Errorf("invalid TOTP secret")
	}
	for {
		if m := len(norm) % 8; m != 0 {
			norm += "="
		} else {
			break
		}
	}
	key, err := base32.StdEncoding.DecodeString(norm)
	if err != nil || len(key) == 0 {
		return p, fmt.Errorf("invalid base32 TOTP secret")
	}
	p.key = key
	p.secretB = base32.StdEncoding.EncodeToString(key)
	switch p.alg {
	case "SHA256":
		p.hashFn = sha256.New
	case "SHA512":
		p.hashFn = sha512.New
	default:
		p.hashFn = sha1.New
	}
	return p, nil
}

// ValidateTOTPSecret reports whether secret parses as a usable TOTP secret
// (raw Base32 or otpauth://totp/ URI). Error messages never contain the secret.
func ValidateTOTPSecret(secret string) error {
	_, err := parseTOTPSecret(secret)
	return err
}

// TOTPAt computes the code for at, with digits/period/algorithm taken from an
// otpauth URI when secret is one (otherwise 6 digits, 30s, SHA1). It also
// returns the seconds remaining until the code rolls over.
func TOTPAt(secret string, at time.Time) (string, int, error) {
	p, err := parseTOTPSecret(secret)
	if err != nil {
		return "", 0, err
	}
	unix := at.Unix()
	if unix < 0 {
		return "", 0, fmt.Errorf("time is before the Unix epoch")
	}
	period := int64(p.period)
	counter := uint64(unix / period)
	remaining := int(period - (unix % period))

	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(p.hashFn, p.key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint64(sum[offset]&0x7f) << 24) |
		(uint64(sum[offset+1]) << 16) |
		(uint64(sum[offset+2]) << 8) |
		uint64(sum[offset+3])
	mod := uint64(1)
	for i := 0; i < p.digits; i++ {
		mod *= 10
	}
	code := binCode % mod
	return fmt.Sprintf(fmt.Sprintf("%%0%dd", p.digits), code), remaining, nil
}

// CurrentTOTP computes the TOTP code for now.
func CurrentTOTP(secret string) (string, int, error) {
	return TOTPAt(secret, time.Now())
}
