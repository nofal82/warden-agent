package identity

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"
)

// Bundle limits (agent-identity §4.3; executor-ipc R51).
const (
	MaxEnrollBundleBytes = 64 << 10
	maxCABytes           = 8 << 10
	maxManifestB64Bytes  = 32 << 10 // decoded manifest limit (§4.3)
	bindingSecretLen     = 32
)

// bindingContext is the R52 domain-separation prefix of the binding MAC.
const bindingContext = "warden/v1/executor-key-binding"

// ErrEnrollBundle: the bundle is not a valid §4.3 enroll bundle.
// Messages never carry a field's value, only its name.
var ErrEnrollBundle = errors.New("identity: invalid enrollment bundle")

// §4.3 integers: format_version is exactly "1"; expires_at is the
// token-expires form of §4.7.
var expiresRE = regexp.MustCompile(`^[1-9][0-9]{0,11}$`)

// EnrollBundle is a decoded, validated §4.3 enroll bundle. secret is the
// executor_binding_secret; BindingMAC uses it once and clears it (R52).
type EnrollBundle struct {
	ServerID       string
	Token          string
	ExpiresAt      int64
	Endpoints      Endpoints
	AgentCA        []byte // canonical PEM re-encoding of the DER
	ControlPlaneCA []byte // canonical PEM re-encoding of the DER
	// ControlPlaneCADER is the DER the keyset's CA fingerprint is over
	// (R10b item 1).
	ControlPlaneCADER []byte
	// Manifest is the bundle's signed manifest bytes, unverified: the
	// installer never trusts them (agent-packaging R22). Nil when absent.
	Manifest []byte
	secret   []byte
}

// Wipe overwrites the secret in memory, best effort (R52). Go strings,
// such as the token, cannot be cleared.
func (b *EnrollBundle) Wipe() {
	clear(b.secret)
	b.secret = nil
}

// bundleFields lists every §4.3 member; true means required for kind
// "enroll". Any other member is refused.
var bundleFields = map[string]bool{
	"format_version":          true,
	"kind":                    true,
	"server_id":               true,
	"token":                   true,
	"expires_at":              true,
	"agent_ca":                true,
	"manifest":                false,
	"enroll_endpoint":         true,
	"agent_endpoint":          true,
	"server_name":             true,
	"executor_binding_secret": true,
	"controlplane_ca":         true,
}

// DecodeEnrollBundle decodes and validates one §4.3 bundle. It accepts
// only kind "enroll" (M2 has no re-enrollment mode) and refuses a bundle
// whose expires_at is not after now. The manifest is kept as bytes only.
func DecodeEnrollBundle(data []byte, now time.Time) (*EnrollBundle, error) {
	if len(data) > MaxEnrollBundleBytes {
		return nil, fmt.Errorf("%w: over %d bytes", ErrEnrollBundle, MaxEnrollBundleBytes)
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: not UTF-8", ErrEnrollBundle)
	}
	m, err := decodeObject(data)
	if err != nil {
		return nil, err
	}
	for name, required := range bundleFields {
		if _, ok := m[name]; required && !ok {
			return nil, fmt.Errorf("%w: missing %s", ErrEnrollBundle, name)
		}
	}
	b := &EnrollBundle{}
	if err := b.fill(m, now); err != nil {
		b.Wipe()
		return nil, err
	}
	return b, nil
}

// fill validates each member of m into b.
func (b *EnrollBundle) fill(m map[string]any, now time.Time) error {
	if n, ok := m["format_version"].(json.Number); !ok || n.String() != "1" {
		return fmt.Errorf("%w: format_version must be 1", ErrEnrollBundle)
	}
	str := func(name string) (string, error) {
		s, ok := m[name].(string)
		if !ok {
			return "", fmt.Errorf("%w: %s is not a string", ErrEnrollBundle, name)
		}
		return s, nil
	}
	kind, err := str("kind")
	if err != nil {
		return err
	}
	if kind != "enroll" {
		return fmt.Errorf("%w: kind must be enroll", ErrEnrollBundle)
	}
	if b.ServerID, err = str("server_id"); err != nil {
		return err
	}
	if ValidateServerID(b.ServerID) != nil {
		return fmt.Errorf("%w: server_id", ErrEnrollBundle)
	}
	if b.Token, err = str("token"); err != nil {
		return err
	}
	if ValidateToken(b.Token) != nil {
		return fmt.Errorf("%w: token", ErrEnrollBundle)
	}
	if err := b.fillExpiry(m, now); err != nil {
		return err
	}
	if err := b.fillEndpoints(str); err != nil {
		return err
	}
	if err := b.fillCAs(str); err != nil {
		return err
	}
	if err := b.fillSecret(str); err != nil {
		return err
	}
	return b.fillManifest(m)
}

// fillManifest decodes the optional manifest: standard base64 with
// padding, canonical spelling, 1 … 32 KiB decoded. Its signature is the
// executor's check, never the installer's (agent-packaging R22).
func (b *EnrollBundle) fillManifest(m map[string]any) error {
	v, ok := m["manifest"]
	if !ok {
		return nil
	}
	s, isStr := v.(string)
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if !isStr || err != nil || len(raw) == 0 || len(raw) > maxManifestB64Bytes || base64.StdEncoding.EncodeToString(raw) != s {
		return fmt.Errorf("%w: manifest", ErrEnrollBundle)
	}
	b.Manifest = raw
	return nil
}

func (b *EnrollBundle) fillExpiry(m map[string]any, now time.Time) error {
	n, ok := m["expires_at"].(json.Number)
	if !ok || !expiresRE.MatchString(n.String()) {
		return fmt.Errorf("%w: expires_at", ErrEnrollBundle)
	}
	v, err := strconv.ParseInt(n.String(), 10, 64)
	if err != nil {
		return fmt.Errorf("%w: expires_at", ErrEnrollBundle)
	}
	if v <= now.Unix() {
		return fmt.Errorf("%w: token already expired", ErrEnrollBundle)
	}
	b.ExpiresAt = v
	return nil
}

func (b *EnrollBundle) fillEndpoints(str func(string) (string, error)) error {
	var err error
	ep := &b.Endpoints
	if ep.Enroll, err = str("enroll_endpoint"); err != nil {
		return err
	}
	if ep.Agent, err = str("agent_endpoint"); err != nil {
		return err
	}
	if ep.ServerName, err = str("server_name"); err != nil {
		return err
	}
	if ValidateEndpoint(ep.Enroll) != nil {
		return fmt.Errorf("%w: enroll_endpoint", ErrEnrollBundle)
	}
	if ValidateEndpoint(ep.Agent) != nil {
		return fmt.Errorf("%w: agent_endpoint", ErrEnrollBundle)
	}
	if ValidateServerName(ep.ServerName) != nil {
		return fmt.Errorf("%w: server_name", ErrEnrollBundle)
	}
	return nil
}

// fillCAs decodes both CA certificates canonically (§4.3) and keeps a
// canonical PEM re-encoding of the DER, never the input bytes.
func (b *EnrollBundle) fillCAs(str func(string) (string, error)) error {
	for _, f := range []struct {
		name  string
		parse func([]byte) error
		dst   *[]byte
	}{
		{"agent_ca", func(d []byte) error { _, err := ParseAgentCA(d); return err }, &b.AgentCA},
		{"controlplane_ca", func(d []byte) error { c, err := ParseControlPlaneCAs(d); return oneCA(c, err) }, &b.ControlPlaneCA},
	} {
		s, err := str(f.name)
		if err != nil {
			return err
		}
		if len(s) > maxCABytes || f.parse([]byte(s)) != nil {
			return fmt.Errorf("%w: %s", ErrEnrollBundle, f.name)
		}
		blk, _ := pem.Decode([]byte(s))
		*f.dst = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: blk.Bytes})
		if f.name == "controlplane_ca" {
			b.ControlPlaneCADER = blk.Bytes
		}
	}
	return nil
}

func oneCA[T any](certs []T, err error) error {
	if err == nil && len(certs) != 1 {
		return ErrEnrollBundle
	}
	return err
}

// fillSecret decodes executor_binding_secret: standard base64 with
// padding, exactly 32 bytes, and only its canonical spelling.
func (b *EnrollBundle) fillSecret(str func(string) (string, error)) error {
	s, err := str("executor_binding_secret")
	if err != nil {
		return err
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(raw) != bindingSecretLen || base64.StdEncoding.EncodeToString(raw) != s {
		clear(raw)
		return fmt.Errorf("%w: executor_binding_secret", ErrEnrollBundle)
	}
	b.secret = raw
	return nil
}

// decodeObject reads one JSON object whose values are strings or numbers,
// walking it token by token: encoding/json would silently keep the last of
// two duplicate members, and Token returns names unescaped, so a duplicate
// spelled with a JSON escape is caught too. Unknown members, other value
// types and trailing data are refused.
func decodeObject(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, fmt.Errorf("%w: not a JSON object", ErrEnrollBundle)
	}
	out := map[string]any{}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: does not parse", ErrEnrollBundle)
		}
		name, _ := k.(string) // object keys are always strings
		if _, known := bundleFields[name]; !known {
			return nil, fmt.Errorf("%w: unknown member", ErrEnrollBundle)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("%w: duplicate member %s", ErrEnrollBundle, name)
		}
		v, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: does not parse", ErrEnrollBundle)
		}
		switch v.(type) {
		case string, json.Number:
			out[name] = v
		default:
			return nil, fmt.Errorf("%w: %s has the wrong type", ErrEnrollBundle, name)
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, fmt.Errorf("%w: does not parse", ErrEnrollBundle)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: data after the object", ErrEnrollBundle)
	}
	return out, nil
}

// BindingMAC returns executor-ipc R52's MAC over pub and wipes the
// secret: it can be computed once (agent-packaging R25).
func (b *EnrollBundle) BindingMAC(pub []byte) [sha256.Size]byte {
	mac := bindingMAC(b.secret, b.ServerID, pub)
	b.Wipe()
	return mac
}

// bindingMAC is executor-ipc R52: HMAC-SHA-256(secret,
// "warden/v1/executor-key-binding" || 0x00 || server_id || public_key).
func bindingMAC(secret []byte, serverID string, pub []byte) [sha256.Size]byte {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(bindingContext))
	h.Write([]byte{0})
	h.Write([]byte(serverID))
	h.Write(pub)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}
