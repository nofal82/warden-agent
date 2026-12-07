package redact

// Issue #41: a value that merely starts with (or ends with, or contains)
// marker text is never treated as already redacted. Only a value that is
// exactly a marker is skipped (§4.3, ruling on PR #10); anything else, such
// as "<marker><secret>", is a value like any other (R31, R32, R12a, R40).
// Otherwise the input would choose its own prefix and pass a secret through.
//
// Every secret here is built at run time from fragments and crypto/rand
// (helpers_test.go); none is a literal.

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

// mpCase is one attack shape. in builds the input for class c from a fresh
// secret; secrets are the texts that must be gone; want lists acceptable
// markers, at least one of which must be in the output.
type mpCase struct {
	name    string
	classes []Class
	field   func(c Class) Field
	build   func(c Class) (in string, secrets []string, want []string)
}

// mpValue is a random value for a value detector (after a key): long and
// mixed enough to be unmistakable in the output.
func mpValue() string { return "pw" + randFrom(alphaAlnum, 18) }

// mpPseudonymShape is "u-" and 16 lowercase hex: the shape of an R12a
// pseudonym, chosen by the input.
func mpPseudonymShape() string { return "u-" + randFrom(alphaHexLower, 16) }

func mpKey(c Class, value string) (string, []string) {
	return "DB_PASSWORD=" + value, []string{classMarker(c, "secret-assignment")}
}

func marker(c Class, id string) string { return classMarker(c, id) }

func markerPrefixCases() []mpCase {
	tok := func(c Class) []string { return []string{classMarker(c, "warden-enrollment-token")} }
	jwtM := func(c Class) []string { return []string{classMarker(c, "jwt")} }
	value := func(prefix func(c Class) string, suffix func(c Class) string) func(c Class) (string, []string, []string) {
		return func(c Class) (string, []string, []string) {
			v := mpValue()
			in, want := mpKey(c, prefix(c)+v+suffix(c))
			return in, []string{v}, want
		}
	}
	none := func(Class) string { return "" }
	fixed := func(s string) func(Class) string { return func(Class) string { return s } }
	return []mpCase{
		// Marker prefix + self-identifying secret.
		{name: "detector marker + token, no separator", build: func(c Class) (string, []string, []string) {
			s := wdnToken()
			return marker(c, "jwt") + s, []string{s}, tok(c)
		}},
		{name: "detector marker + space + token", build: func(c Class) (string, []string, []string) {
			s := wdnToken()
			return marker(c, "jwt") + " " + s, []string{s}, tok(c)
		}},
		{name: "own marker + token, no separator", build: func(c Class) (string, []string, []string) {
			s := wdnToken()
			return marker(c, "warden-enrollment-token") + s, []string{s}, tok(c)
		}},
		{name: "short marker + jwt, no separator", build: func(c Class) (string, []string, []string) {
			s := makeJWT()
			return classShortMarker(c) + s, []string{s}, jwtM(c)
		}},
		{name: "own marker + aws key id", build: func(c Class) (string, []string, []string) {
			s := akia()
			return Marker("aws-access-key-id") + s, []string{s}, []string{classMarker(c, "aws-access-key-id")}
		}},
		// Secret + marker suffix.
		{name: "token + marker suffix", build: func(c Class) (string, []string, []string) {
			s := wdnToken()
			return s + " " + marker(c, "warden-enrollment-token"), []string{s}, tok(c)
		}},
		{name: "jwt + marker suffix, no separator", build: func(c Class) (string, []string, []string) {
			s := makeJWT()
			return s + Marker("jwt"), []string{s}, jwtM(c)
		}},
		// Value detectors: the value after the key starts with a marker.
		{name: "key = own marker + value", build: value(func(c Class) string { return marker(c, "secret-assignment") }, none)},
		{name: "key = bracket marker + value", build: value(fixed(Marker("secret-assignment")), none)},
		{name: "key = name marker + value", build: value(fixed("redacted-secret-assignment"), none)},
		{name: "key = short marker + value", build: value(fixed(ShortMarker), none)},
		{name: "key = unit marker + value", build: value(fixed("REDACTED-secret-assignment.service"), none)},
		{name: "key = value + marker suffix", build: value(none, fixed(Marker("secret-assignment")))},
		{name: "authorization bearer = marker + value", build: func(c Class) (string, []string, []string) {
			v := mpValue()
			return "Authorization: Bearer " + Marker("authorization-header") + v, []string{v},
				[]string{classMarker(c, "authorization-header")}
		}},
		// Marker in the middle of a secret.
		{name: "key = value half + marker + value half", build: func(c Class) (string, []string, []string) {
			a, b := mpValue(), mpValue()
			in, want := mpKey(c, a+ShortMarker+b)
			return in, []string{a, b}, want
		}},
		// Near-miss markers.
		{name: "near miss: missing closing bracket", build: value(fixed("[REDACTED-secret-assignment"), none)},
		{name: "near miss: wrong case", build: value(fixed("[redacted-secret-assignment]"), none)},
		{name: "near miss: extra bracket", build: value(fixed("[[REDACTED-secret-assignment]]"), none)},
		{name: "near miss: one character off in id", build: value(fixed("[REDACTED-secret-assignmenx]"), none)},
		{name: "near miss alone: unknown id is a value", build: func(c Class) (string, []string, []string) {
			v := "[REDACTED-" + randFrom(alphaLower, 10) + "]"
			in, want := mpKey(c, v)
			return in, []string{v}, want
		}},
		// Repeated markers.
		{name: "key = marker x4 + value", build: value(fixed(strings.Repeat(Marker("secret-assignment"), 4)), none)},
		{name: "marker x4 + space + token", build: func(c Class) (string, []string, []string) {
			s := wdnToken()
			return strings.Repeat(marker(c, "jwt"), 4) + " " + s, []string{s}, tok(c)
		}},
		// Pseudonym-shaped prefixes.
		{name: "key = pseudonym shape + value", build: value(func(Class) string { return mpPseudonymShape() }, none)},
		{name: "pseudonym shape + token, no separator", build: func(c Class) (string, []string, []string) {
			s := wdnToken()
			return mpPseudonymShape() + s, []string{s}, tok(c)
		}},
		// R12a markerPrefix: home-directory names.
		{name: "/home/<marker><token>/x", classes: []Class{TPath, EText}, build: func(c Class) (string, []string, []string) {
			s := wdnToken()
			// Whole component is a name: a user-name marker or the detector's.
			return "/home/" + marker(c, "jwt") + s + "/x", []string{s},
				append(tok(c), classMarker(c, "jwt"), UserNameMarker, NameUserNameMarker)
		}},
		{name: "/home/<marker>/<token>", classes: []Class{TPath, EText}, build: func(c Class) (string, []string, []string) {
			s := wdnToken()
			return "/home/" + marker(c, "jwt") + "/" + s, []string{s}, tok(c)
		}},
		{name: "HomeRoot <marker><token>/x", classes: []Class{TPath},
			field: func(Class) Field { return Field{Class: TPath, MaxBytes: typedMax, HomeRoot: true} },
			build: func(c Class) (string, []string, []string) {
				s := wdnToken()
				return "redacted-jwt" + s + "/x", []string{s}, append(tok(c), NameUserNameMarker)
			}},
		{name: "HomeRoot <marker> <user name>/x", classes: []Class{TPath},
			field: func(Class) Field { return Field{Class: TPath, MaxBytes: typedMax, HomeRoot: true} },
			build: func(c Class) (string, []string, []string) {
				n := c24Name()
				return NameUserNameMarker + " " + n + "/x", []string{n}, []string{NameUserNameMarker}
			}},
	}
}

func TestMarkerPrefixSecretsRedacted(t *testing.T) {
	for _, tc := range markerPrefixCases() {
		classes := tc.classes
		if classes == nil {
			classes = scannedClasses
		}
		for _, c := range classes {
			t.Run(tc.name+"/"+className(c), func(t *testing.T) {
				f := fieldFor(c)
				if tc.field != nil {
					f = tc.field(c)
				}
				in, secrets, want := tc.build(c)
				out, _, err := testRedactor().Redact(bg, f, in, nil)
				if err != nil {
					t.Fatalf("Redact error: %v", err)
				}
				for _, s := range secrets {
					if strings.Contains(out, s) {
						t.Errorf("secret passed through: input shape %q, output %q",
							strings.ReplaceAll(in, s, "<SECRET>"), strings.ReplaceAll(out, s, "<SECRET>"))
					}
				}
				found := false
				for _, w := range want {
					found = found || strings.Contains(out, w)
				}
				if !found {
					t.Errorf("output %q has none of the markers %q", out, want)
				}
				again, _, err := testRedactor().Redact(bg, f, out, nil)
				if err != nil || again != out {
					t.Errorf("not a fixed point (R32): %q -> (%q, %v)", out, again, err)
				}
			})
		}
	}
}

// R32 and §4.3: a value that is exactly a marker or a pseudonym, alone or
// after a key, is output of an earlier pass and stays unchanged.
func TestMarkerPrefixExactMarkerUnchanged(t *testing.T) {
	values := append(allMarkers(), "u-"+strings.Repeat("0a", 8))
	for _, c := range scannedClasses {
		for _, m := range values {
			for _, in := range []string{m, "DB_PASSWORD=" + m} {
				out, rep := mustRedact(t, fieldFor(c), in, nil)
				if out != in || replacedTotal(rep) != 0 {
					t.Errorf("%s: exact marker %q changed to %q", className(c), in, out)
				}
			}
		}
	}
}

// mpDerive builds n characters of alphabet deterministically from seed, so
// a fuzz failure reproduces; the result is never a literal in the source.
func mpDerive(seed, alphabet string, n int) string {
	b := make([]byte, 0, n)
	h := sha256.Sum256([]byte(seed))
	for len(b) < n {
		for _, x := range h {
			if len(b) == n {
				break
			}
			b = append(b, alphabet[int(x)%len(alphabet)])
		}
		h = sha256.Sum256(h[:])
	}
	return string(b)
}

// mpFuzzSecret returns the secret of shape i and the text to place after
// the prefix.
func mpFuzzSecret(i uint8, seed string) (secret, tail string) {
	switch i % 3 {
	case 0:
		s := "wdn1" + "_" + mpDerive(seed, alphaB64URL, 43)
		return s, s
	case 1:
		s := jwtHeader() + "." + mpDerive(seed+"p", alphaB64URL, 24) + "." + mpDerive(seed+"s", alphaB64URL, 43)
		return s, s
	default:
		// The AWS key ID needs a word start (§4.2), so a space separates it.
		s := "AK" + "IA" + mpDerive(seed, alphaUpperB32, 16)
		return s, " " + s
	}
}

func FuzzMarkerPrefix(f *testing.F) {
	for _, m := range allMarkers() {
		f.Add(m, uint8(0), uint8(0))
		f.Add(m+m, uint8(1), uint8(3))
		f.Add("DB_PASSWORD="+m, uint8(2), uint8(1))
		f.Add("/home/"+m, uint8(0), uint8(1))
	}
	f.Add("u-0123456789abcdef", uint8(1), uint8(4))
	f.Add("[REDACTED-jwt", uint8(0), uint8(2))
	f.Add("[[REDACTED-jwt]]", uint8(1), uint8(3))
	f.Add("[redacted-jwt]", uint8(2), uint8(0))
	f.Add("REDACTED-jwt.service", uint8(0), uint8(4))
	f.Fuzz(func(t *testing.T, prefix string, shape, class uint8) {
		if len(prefix) > 128 {
			return
		}
		c := scannedClasses[int(class)%len(scannedClasses)]
		fld := fieldFor(c)
		secret, tail := mpFuzzSecret(shape, prefix)
		in := prefix + tail
		defer catchPanic(t, "Redact")
		out, _, err := testRedactor().Redact(bg, fld, in, fuzzPseudonymizer)
		if strings.Contains(out, secret) && !mpNoWordStart(c, in, secret) {
			t.Fatalf("%s: secret passed through after prefix %q: %q", className(c), prefix,
				strings.ReplaceAll(out, secret, "<SECRET>"))
		}
		if err != nil {
			return
		}
		again, _, err := testRedactor().Redact(bg, fld, out, fuzzPseudonymizer)
		if err != nil || again != out {
			t.Fatalf("%s: not a fixed point (R32): %q -> (%q, %v)", className(c), out, again, err)
		}
	})
}

// mpNoWordStart reports whether normalisation (§4.4) joined the secret to a
// word character before it, as escape stripping does for "0\x1b " + key.
// The AWS key ID then has no word start, which §4.2 requires: that is not
// a marker bypass, so the fuzz oracle does not count it (fuzz seed
// 346b1e9650411a00).
func mpNoWordStart(c Class, in, secret string) bool {
	n, err := normalise(c, in, &NormCounts{}, func() error { return nil })
	if err != nil {
		return false
	}
	i := strings.Index(n, secret)
	return i > 0 && strings.HasPrefix(secret, "AK") && isWordByte(n[i-1])
}

// Security review of #41: the R32 post-check drop (homeFirstSettled) fires
// on a first component that a detector turned into "<marker> <raw text>",
// and leaves benign HomeRoot paths alone.
func TestHomeFirstSettledDrop(t *testing.T) {
	f := Field{Class: TPath, MaxBytes: typedMax, HomeRoot: true}
	tok := "wdn1" + "_" + strings.Repeat("0", 43)
	// Only a detector whose span extends over the leading "/" (the token,
	// issue #14) puts a marker into the first component.
	for _, in := range []string{"/" + tok + " x/y", "/" + tok + ",x"} {
		if out, _, err := testRedactor().Redact(bg, f, in, nil); !errors.Is(err, ErrPostCheck) {
			t.Errorf("%q: (%q, %v), want ErrPostCheck (marker followed by raw text)", strings.ReplaceAll(in, tok, "<TOKEN>"), out, err)
		}
	}
	for _, in := range []string{"alice/My Files/x", "john smith/x", mpPseudonymShape() + " x/y", "/" + tok + " /y", "/" + tok + "/y", "/" + akia() + " x/y"} {
		if out, _, err := testRedactor().Redact(bg, f, in, fuzzPseudonymizer); err != nil {
			t.Errorf("%q: dropped (%v); a benign or settled path must not be", strings.ReplaceAll(in, tok, "<TOKEN>"), err)
		} else if again, _, err := testRedactor().Redact(bg, f, out, fuzzPseudonymizer); err != nil || again != out {
			t.Errorf("%q: second pass (%q, %v) over %q: not a fixed point", strings.ReplaceAll(in, tok, "<TOKEN>"), again, err, out)
		}
	}
}

// Security review of #41: only the exact dropped-line text, ending the
// item or its line, is skipped after a key; anything longer or different
// is redacted, and a secret on the next line is still found.
func TestExactLineDroppedNegatives(t *testing.T) {
	sec := mpValue()
	for _, c := range []Class{EText, TText} {
		for _, in := range []string{
			"DB_PASSWORD=" + LineDroppedText + "x",
			"DB_PASSWORD=" + LineDroppedText + "\"",
		} {
			out, _, err := testRedactor().Redact(bg, fieldFor(c), in, nil)
			if err == nil && strings.Contains(out, "DB_PASSWORD="+LineDroppedText) {
				t.Errorf("%s: %q kept as the marker: %q", className(c), in, out)
			}
		}
		if c != EText {
			continue // T-TEXT has no lines: a newline becomes a space (§4.2)
		}
		in := "DB_PASSWORD=" + LineDroppedText + "\nDB_PASSWORD=" + sec
		out, _, err := testRedactor().Redact(bg, fieldFor(c), in, nil)
		if err != nil || strings.Contains(out, sec) || !strings.Contains(out, "DB_PASSWORD="+LineDroppedText+"\n") {
			t.Errorf("%s: marker line then a secret line: (%q, %v)", className(c), strings.ReplaceAll(out, sec, "<SECRET>"), err)
		}
	}
}
