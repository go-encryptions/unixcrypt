package unixcrypt

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Default verification ceilings. The specification limits (MaxRounds, bcrypt
// cost 31) describe what an algorithm can encode, not what a server should
// compute for a hash it did not produce: a hostile "$6$rounds=999999999$..."
// costs minutes of CPU and "$2b$31$..." about a day.
//
// DefaultMaxVerifyRounds is a judgement call, not a standard: Drepper's spec
// gives a default of 5000 and a range of 1000 to 999,999,999, and OWASP says
// nothing on SHA-crypt. 5 million is 1000 times the default; the 2026-12-11
// audit measured 146.55 ms per million SHA-512 rounds, so about 0.7 s at the
// limit versus about 2.5 minutes at the spec maximum. DefaultMaxVerifyBcryptCost
// is 16: OWASP asks for a work factor of at least 10, and the audit measured
// 202 ms at cost 12, so about 3 s at cost 16 versus about a day at 31.
const (
	DefaultMaxVerifyRounds     = 5_000_000
	DefaultMaxVerifyBcryptCost = 16
)

// ErrCostTooHigh is matched (errors.Is) by the *CostError returned when a hash
// asks for more work than the Limits allow. Nothing was computed.
var ErrCostTooHigh = errors.New("unixcrypt: hash cost exceeds the verification limit")

// ErrBadHash is returned when the stored hash is not a recognised, well-formed
// MD5-crypt, SHA-crypt or bcrypt string.
var ErrBadHash = errors.New("unixcrypt: malformed or unsupported hash")

// CostError reports a hash refused by a verification limit.
type CostError struct {
	Scheme string // "sha-crypt" or "bcrypt"
	Param  string // "rounds" or "cost"
	Value  string // the value read from the hash, as written (may exceed int)
	Max    int    // the limit that applied
}

func (e *CostError) Error() string {
	return fmt.Sprintf("unixcrypt: %s %s=%s exceeds the verification limit %d", e.Scheme, e.Param, e.Value, e.Max)
}

// Is makes errors.Is(err, ErrCostTooHigh) true.
func (e *CostError) Is(target error) bool { return target == ErrCostTooHigh }

// Limits caps the work Verify performs for a hash it did not create. A zero
// field selects the default; there is no "unlimited" value, set a large one
// explicitly (for example MaxRounds) to accept spec-maximum hashes.
type Limits struct {
	MaxRounds     int // SHA-crypt rounds=, default DefaultMaxVerifyRounds
	MaxBcryptCost int // bcrypt cost, default DefaultMaxVerifyBcryptCost
}

func (l Limits) rounds() int {
	if l.MaxRounds <= 0 {
		return DefaultMaxVerifyRounds
	}
	return l.MaxRounds
}

func (l Limits) bcost() int {
	if l.MaxBcryptCost <= 0 {
		return DefaultMaxVerifyBcryptCost
	}
	return l.MaxBcryptCost
}

// Verify reports whether password matches the crypt(3) hash, comparing in
// constant time and refusing hashes above the default Limits with a
// *CostError before computing anything. A wrong password is (false, nil).
func Verify(password, hash string) (bool, error) {
	return VerifyWithLimits(password, hash, Limits{})
}

// VerifyWithLimits is Verify with caller-chosen ceilings.
func VerifyWithLimits(password, hash string, lim Limits) (bool, error) {
	var got string
	var err error
	switch {
	case strings.HasPrefix(hash, "$1$"):
		salt, _, ok := strings.Cut(hash[3:], "$")
		if !ok {
			return false, ErrBadHash
		}
		got, err = MD5Crypt(password, salt)
	case strings.HasPrefix(hash, "$5$"), strings.HasPrefix(hash, "$6$"):
		got, err = verifySHA(password, hash, lim.rounds())
	case len(hash) == 60 && hash[0] == '$' && hash[1] == '2' && hash[3] == '$' && hash[6] == '$':
		got, err = verifyBcrypt(password, hash, lim.bcost())
	default:
		return false, ErrBadHash
	}
	if err != nil {
		if errors.Is(err, ErrCostTooHigh) || errors.Is(err, ErrPasswordTooLong) || errors.Is(err, ErrBadHash) {
			return false, err
		}
		// Any other failure comes from parsing the stored hash (bad prefix,
		// cost below 4, bad salt), not from the caller's password.
		return false, fmt.Errorf("%w: %v", ErrBadHash, err)
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(hash)) == 1, nil
}

func verifySHA(password, hash string, max int) (string, error) {
	salt, _, ok := cutLast(hash[3:], '$') // "[rounds=N$]salt", digest
	if !ok {
		return "", ErrBadHash
	}
	if r, ok := strings.CutPrefix(salt, "rounds="); ok {
		if num, _, found := strings.Cut(r, "$"); found && isAllDigits(num) {
			if v, err := strconv.Atoi(num); err != nil || v > max {
				return "", &CostError{Scheme: "sha-crypt", Param: "rounds", Value: num, Max: max}
			}
		}
	}
	if hash[1] == '6' {
		return computeSHA512(password, salt, 0)
	}
	return computeSHA256(password, salt, 0)
}

func cutLast(s string, sep byte) (before, after string, found bool) {
	if strings.IndexByte(s, sep) < 0 {
		return s, "", false
	}
	i := strings.LastIndexByte(s, sep)
	return s[:i], s[i+1:], true
}

// Seams: the functions that spend the work, replaced by tests that must never
// reach them for an over-limit hash.
var (
	computeSHA256 = SHA256Crypt
	computeSHA512 = SHA512Crypt
	computeBcrypt = BcryptFromMCF
)

func verifyBcrypt(password, hash string, max int) (string, error) {
	prefix := hash[1:3]
	if !isDigit(hash[4]) || !isDigit(hash[5]) {
		return "", ErrBadHash
	}
	cost := int(hash[4]-'0')*10 + int(hash[5]-'0')
	if cost > max {
		return "", &CostError{Scheme: "bcrypt", Param: "cost", Value: hash[4:6], Max: max}
	}
	return computeBcrypt(password, prefix, hash[4:])
}
