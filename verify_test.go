package unixcrypt

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestVerifyRoundTrip(t *testing.T) {
	salt16 := []byte("0123456789abcdef")
	var hashes []string
	for _, f := range []func() (string, error){
		func() (string, error) { return MD5Crypt("pw", "saltsalt") },
		func() (string, error) { return SHA256Crypt("pw", "saltsalt", 0) },
		func() (string, error) { return SHA512Crypt("pw", "saltsalt", 1000) },
		func() (string, error) { return Bcrypt("pw", "2b", 4, salt16) },
		func() (string, error) { return Bcrypt("pw", "2y", 5, salt16) },
	} {
		h, err := f()
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, h)
	}
	for _, h := range hashes {
		if ok, err := Verify("pw", h); err != nil || !ok {
			t.Errorf("Verify(pw, %s) = %v, %v", h, ok, err)
		}
		if ok, err := Verify("wrong", h); err != nil || ok {
			t.Errorf("Verify(wrong, %s) = %v, %v", h, ok, err)
		}
	}
}

// stubCompute replaces the work functions; calls counts how often one ran.
func stubCompute(t *testing.T) *int {
	t.Helper()
	calls := new(int)
	s256, s512, bc := computeSHA256, computeSHA512, computeBcrypt
	t.Cleanup(func() { computeSHA256, computeSHA512, computeBcrypt = s256, s512, bc })
	computeSHA256 = func(_, _ string, _ int) (string, error) { *calls++; return "", nil }
	computeSHA512 = computeSHA256
	computeBcrypt = func(_, _, _ string) (string, error) { *calls++; return "", nil }
	return calls
}

func TestVerifyBoundaryIsInclusive(t *testing.T) {
	calls := stubCompute(t)
	for _, h := range []string{
		"$6$rounds=5000000$saltsalt$x", "$5$rounds=5000000$saltsalt$x",
		"$2b$16$" + strings.Repeat("A", 53),
	} {
		before := *calls
		if _, err := Verify("pw", h); err != nil || *calls != before+1 {
			t.Errorf("%s: err=%v calls=%d, want the work to run", h, err, *calls-before)
		}
	}
}

func TestVerifyRefusesOverBound(t *testing.T) {
	calls := stubCompute(t)
	defer func() {
		if *calls != 0 {
			t.Errorf("work ran %d times for over-limit hashes", *calls)
		}
	}()
	salt22 := "abcdefghijklmnopqrstuu"
	body := salt22 + strings.Repeat("A", 31)
	cases := []struct {
		name, hash string
		lim        Limits
		want       string
	}{
		{"sha512 spec max", "$6$rounds=999999999$saltsalt$" + strings.Repeat("A", 86), Limits{}, "999999999"},
		{"sha256 just over", "$5$rounds=5000001$saltsalt$" + strings.Repeat("A", 43), Limits{}, "5000001"},
		{"sha 23 digits", "$6$rounds=99999999999999999999999$saltsalt$x", Limits{}, "99999999999999999999999"},
		{"sha custom limit", "$6$rounds=2000$saltsalt$x", Limits{MaxRounds: 1999}, "2000"},
		{"bcrypt 31", "$2b$31$" + body, Limits{}, "31"},
		{"bcrypt 17", "$2a$17$" + body, Limits{}, "17"},
		{"bcrypt custom", "$2y$11$" + body, Limits{MaxBcryptCost: 10}, "11"},
	}
	for _, c := range cases {
		start := time.Now()
		ok, err := VerifyWithLimits("pw", c.hash, c.lim)
		if ok || !errors.Is(err, ErrCostTooHigh) {
			t.Errorf("%s: ok=%v err=%v, want ErrCostTooHigh", c.name, ok, err)
			continue
		}
		var ce *CostError
		if !errors.As(err, &ce) || ce.Value != c.want {
			t.Errorf("%s: CostError = %+v, want value %s", c.name, ce, c.want)
		}
		if time.Since(start) > time.Second {
			t.Errorf("%s: refusal took %v: something was computed", c.name, time.Since(start))
		}
	}
}

func TestVerifyLimitsAreCallerRaisable(t *testing.T) {
	// The raised bound lets the hash through the gate (it then simply fails to
	// match); only cheap hashes are computed here.
	h, err := SHA256Crypt("pw", "saltsalt", 6000)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWithLimits("pw", h, Limits{MaxRounds: 5000}); !errors.Is(err, ErrCostTooHigh) {
		t.Fatalf("want refusal at limit 5000, got %v", err)
	}
	if ok, err := VerifyWithLimits("pw", h, Limits{MaxRounds: 6000}); err != nil || !ok {
		t.Fatalf("limit 6000: %v %v", ok, err)
	}
}

func TestCutLast(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("cutLast panicked: %v", r)
		}
	}()
	if b, a, ok := cutLast("x$y$z", '$'); b != "x$y" || a != "z" || !ok {
		t.Errorf("found: %q %q %v", b, a, ok)
	}
	if b, a, ok := cutLast("xyz", '$'); b != "xyz" || a != "" || ok {
		t.Errorf("absent: %q %q %v", b, a, ok)
	}
}

func TestVerifyMalformed(t *testing.T) {
	for _, h := range []string{"", "plain", "$2c$04$" + strings.Repeat("A", 53), "$2b$03$" + strings.Repeat("A", 53), "$1$a!b$x", "$5$nosep", "$2b$1x$" + strings.Repeat("A", 53), "$7$x$y", "$1$nosep", "$6$nosep", "$2b$xx$" + strings.Repeat("A", 53), "$2b$04$short"} {
		if ok, err := Verify("pw", h); ok || !errors.Is(err, ErrBadHash) {
			t.Errorf("Verify(%q) = %v, %v, want ErrBadHash", h, ok, err)
		}
	}
}

func TestCreationUnboundedByVerifyLimits(t *testing.T) {
	// Hashing at an explicit high cost must still be accepted (validation only;
	// no expensive hash is computed).
	if n, _ := clampRounds(10_000_000); n != 10_000_000 {
		t.Fatalf("clampRounds changed: %d", n)
	}
	if _, err := Bcrypt("pw", "2b", 32, make([]byte, 16)); err == nil {
		t.Fatal("cost 32 must stay invalid")
	}
}
