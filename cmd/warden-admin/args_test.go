package main

// Attack tests for the installer arguments (agent-packaging §4.6, R20,
// AC12; agent-identity R10a, §4.3a). Written before the implementation:
// they fail against the stub of args.go.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"strconv"
	"strings"
	"testing"
)

// fpHex is a fingerprint-shaped value derived at runtime, not a literal.
var fpHex = func() string {
	s := sha256.Sum256([]byte("FAKE-ROOT-KEY-123"))
	return hex.EncodeToString(s[:])
}()

const (
	argEnroll  = "--enrollment-bundle"
	argBundle  = "--install-bundle"
	argFP      = "--root-key-fingerprint"
	argMinKS   = "--min-keyset-sequence"
	argMinCat  = "--min-catalog-sequence"
	argMinRel  = "--min-release-sequence"
	maxSeqText = "9223372036854775807" // 2^63 − 1
)

var argOrder = []string{argEnroll, argBundle, argFP, argMinKS, argMinCat, argMinRel}

// validFlags are the six §4.6 arguments with valid values.
func validFlags() map[string]string {
	return map[string]string{
		argEnroll: "/root/warden-enroll.json",
		argBundle: "/root/install-bundle",
		argFP:     fpHex,
		argMinKS:  "1",
		argMinCat: "42",
		argMinRel: maxSeqText,
	}
}

// argv renders flags in §4.6 order as "--name value".
func argv(flags map[string]string) []string {
	var out []string
	for _, k := range argOrder {
		if v, ok := flags[k]; ok {
			out = append(out, k, v)
		}
	}
	return out
}

func with(k, v string) map[string]string {
	m := validFlags()
	m[k] = v
	return m
}

func without(k string) map[string]string {
	m := validFlags()
	delete(m, k)
	return m
}

func wantArgsRefused(t *testing.T, args []string, secretish ...string) {
	t.Helper()
	a, err := parseInstallArgs(args)
	if !errors.Is(err, errArgs) {
		t.Fatalf("parseInstallArgs(%q) err = %v, want errArgs", args, err)
	}
	if a != (installArgs{}) {
		t.Error("refusal returned non-zero installArgs")
	}
	// §4.6/stub contract: the message names the argument, never a value.
	for _, v := range secretish {
		if v != "" && strings.Contains(err.Error(), v) {
			t.Errorf("error %q echoes the value %q", err, v)
		}
	}
}

// requireValidParse is each refusal row's control: the unmodified
// arguments parse, so the row's refusal is caused by its own change.
func requireValidParse(t *testing.T) {
	t.Helper()
	if _, err := parseInstallArgs(argv(validFlags())); err != nil {
		t.Fatalf("control: parseInstallArgs(valid) = %v", err)
	}
}

func TestParseInstallArgs(t *testing.T) {
	t.Parallel()
	fpBytes, err := hex.DecodeString(fpHex)
	if err != nil {
		t.Fatal(err)
	}

	// Case 6: valid, mixing "--name value" and "--name=value", with the
	// boundary minimums 1 and 2^63 − 1.
	t.Run("valid", func(t *testing.T) {
		f := validFlags()
		args := []string{
			argEnroll + "=" + f[argEnroll], argBundle, f[argBundle],
			argFP + "=" + f[argFP], argMinKS, f[argMinKS],
			argMinCat + "=" + f[argMinCat], argMinRel, f[argMinRel],
		}
		a, err := parseInstallArgs(args)
		if err != nil {
			t.Fatalf("parseInstallArgs(valid) = %v", err)
		}
		want := installArgs{
			EnrollmentBundle: f[argEnroll], InstallBundle: f[argBundle],
			RootKeyFingerprint: [32]byte(fpBytes), MinKeyset: 1, MinCatalog: 42, MinRelease: math.MaxInt64,
		}
		if a != want {
			t.Errorf("parsed %+v, want %+v", a, want)
		}
	})

	// Case 7: each argument missing, alone.
	t.Run("missing", func(t *testing.T) {
		requireValidParse(t)
		for _, k := range argOrder {
			wantArgsRefused(t, argv(without(k)))
		}
		wantArgsRefused(t, nil)
		wantArgsRefused(t, append(argv(without(argMinRel)), argMinRel)) // flag with no value
	})

	// Case 8: duplicated, with the same value and in mixed forms.
	t.Run("duplicated", func(t *testing.T) {
		requireValidParse(t)
		wantArgsRefused(t, append(argv(validFlags()), argMinCat, "42"))
		wantArgsRefused(t, append(argv(validFlags()), argFP+"="+fpHex))
		wantArgsRefused(t, append(argv(validFlags()), argEnroll, "/root/other.json"))
	})

	// Case 9: unknown arguments, option injection and positional extras.
	t.Run("unknown", func(t *testing.T) {
		requireValidParse(t)
		for _, extra := range [][]string{
			{"--force"}, {"--config=/tmp/x"}, {"-v"}, {"extra"}, {"--"},
			{"--Root-Key-Fingerprint", fpHex}, {"-root-key-fingerprint", fpHex},
			{"--min-keyset-sequence\x00", "1"}, {""},
		} {
			wantArgsRefused(t, append(argv(validFlags()), extra...))
		}
		// A value that looks like the next flag is the flag's value only if
		// it is a valid value; here it is not an absolute path.
		wantArgsRefused(t, argv(with(argEnroll, argBundle)))
	})

	// Case 10: malformed fingerprint: uppercase, 63 and 65 characters,
	// non-hex, whitespace, 0x prefix, colon separated.
	t.Run("malformed fingerprint", func(t *testing.T) {
		requireValidParse(t)
		for _, v := range []string{
			strings.ToUpper(fpHex), fpHex[:63], fpHex + "0", strings.Repeat("g", 64),
			" " + fpHex[1:], fpHex[:63] + "\n", "0x" + fpHex[2:], "", strings.Repeat(fpHex, 160),
		} {
			wantArgsRefused(t, argv(with(argFP, v)), v)
		}
	})

	// Case 11: malformed sequences on each of the three minimums: 0,
	// leading zero, 2^63, signs, spaces, hex, 20 digits, empty.
	t.Run("malformed sequence", func(t *testing.T) {
		requireValidParse(t)
		for _, k := range []string{argMinKS, argMinCat, argMinRel} {
			for _, v := range []string{
				"0", "01", "9223372036854775808", strconv.FormatUint(math.MaxUint64, 10),
				"-1", "+1", " 1", "1 ", "0x10", "1e3", "١", "", "10000000000000000000",
			} {
				wantArgsRefused(t, argv(with(k, v)))
			}
		}
	})
}

// FuzzParseInstallArgs: never panics; a refusal is errArgs with zero
// values; an acceptance has absolute paths and minimums in 1 … 2^63 − 1,
// and re-rendering the parsed values parses to the same result. The valid
// seed must be accepted. Arguments are joined by NUL in the fuzz input.
func FuzzParseInstallArgs(f *testing.F) {
	valid := strings.Join(argv(validFlags()), "\x00")
	f.Add(valid)
	f.Add(strings.Join(argv(with(argFP, strings.ToUpper(fpHex))), "\x00"))
	f.Add(strings.Join(argv(with(argMinKS, "01")), "\x00"))
	f.Add(strings.Join(argv(with(argMinRel, "9223372036854775808")), "\x00"))
	f.Add(strings.Join(append(argv(validFlags()), argMinCat, "42"), "\x00"))
	f.Add(strings.Join(append(argv(validFlags()), "--config=/tmp/x"), "\x00"))
	f.Add(strings.Join(argv(with(argEnroll, "../etc/shadow")), "\x00"))
	f.Add("")

	f.Fuzz(func(t *testing.T, joined string) {
		var args []string
		if joined != "" {
			args = strings.Split(joined, "\x00")
		}
		a, err := parseInstallArgs(args)
		if joined == valid && err != nil {
			t.Fatalf("valid seed refused: %v", err)
		}
		if err != nil {
			if !errors.Is(err, errArgs) || a != (installArgs{}) {
				t.Fatalf("refusal %v with values %+v", err, a)
			}
			return
		}
		for _, p := range []string{a.EnrollmentBundle, a.InstallBundle} {
			if !strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) {
				t.Fatalf("accepted path %q", p)
			}
		}
		for _, n := range []uint64{a.MinKeyset, a.MinCatalog, a.MinRelease} {
			if n < 1 || n > math.MaxInt64 {
				t.Fatalf("accepted minimum %d", n)
			}
		}
		again, err := parseInstallArgs(argv(map[string]string{
			argEnroll: a.EnrollmentBundle, argBundle: a.InstallBundle,
			argFP:    hex.EncodeToString(a.RootKeyFingerprint[:]),
			argMinKS: strconv.FormatUint(a.MinKeyset, 10), argMinCat: strconv.FormatUint(a.MinCatalog, 10),
			argMinRel: strconv.FormatUint(a.MinRelease, 10),
		}))
		if err != nil || again != a {
			t.Fatalf("re-rendered values parse to %+v, %v; want %+v", again, err, a)
		}
	})
}
