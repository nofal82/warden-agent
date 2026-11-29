package resultkey

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executor/rootfile"
)

// Domains of the three signed reply kinds (§4.4), without the 0x00 that is
// appended when signing.
const (
	DomainResult      = "warden/v1/executor-result"
	DomainTrustResult = "warden/v1/executor-trust-result"
	DomainStatus      = "warden/v1/executor-status"
)

const seedSize = ed25519.SeedSize

// ErrNotHardened means the seed was not read because core dumps or
// dumpability were not confirmed off (R29).
var ErrNotHardened = errors.New("process not hardened: dumpable or core limit not zero")

// Harden turns off dumpability and core dumps, then reads both back.
func Harden() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("set not dumpable: %w", err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("set core limit 0: %w", err)
	}
	if !hardened() {
		return ErrNotHardened
	}
	return nil
}

func hardened() bool {
	d, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil || d != 0 {
		return false
	}
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &lim); err != nil {
		return false
	}
	return lim.Cur == 0 && lim.Max == 0
}

// Key is the loaded result key. Its fields are unexported and its String
// methods print only the public fingerprint.
type Key struct {
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
	keyID [sha256.Size]byte
}

// Load reads the seed file (root, mode 0400, exactly 32 bytes, R29).
func Load(p rootfile.Policy, path string) (*Key, error) {
	if !hardened() {
		return nil, ErrNotHardened
	}
	seed, err := p.ReadFile(path, 0o400, seedSize, seedSize)
	if err != nil {
		return nil, fmt.Errorf("result key seed: %w", err)
	}
	return fromSeed(seed)
}

// fromSeed derives the key pair and zeroes the caller's seed buffer.
func fromSeed(seed []byte) (*Key, error) {
	defer clear(seed)
	if len(seed) != seedSize {
		return nil, fmt.Errorf("result key seed has %d bytes, want %d", len(seed), seedSize)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("ed25519 public key has an unexpected type")
	}
	return &Key{priv: priv, pub: pub, keyID: sha256.Sum256(pub)}, nil
}

// Public returns a copy of the raw 32-byte public key.
func (k *Key) Public() ed25519.PublicKey { return append(ed25519.PublicKey(nil), k.pub...) }

// KeyID is SHA-256 of the raw public key (R30).
func (k *Key) KeyID() [sha256.Size]byte { return k.keyID }

// Fingerprint is KeyID as 64 lowercase hex characters (§4.8).
func (k *Key) Fingerprint() string { return hex.EncodeToString(k.keyID[:]) }

// String and GoString use value receivers so that printing a Key value,
// not only a pointer, never reaches the unexported key fields.
func (k Key) String() string   { return "resultkey(" + hex.EncodeToString(k.keyID[:]) + ")" }
func (k Key) GoString() string { return k.String() }

// SignResult signs an envelope result body (§4.6.1).
func (k *Key) SignResult(body *wardenv1.ExecutorResultBody) (*wardenv1.SignedDocument, error) {
	return k.sign(DomainResult, body)
}

// SignTrustResult signs a trust-document result body (§4.6.2).
func (k *Key) SignTrustResult(body *wardenv1.TrustInstallResultBody) (*wardenv1.SignedDocument, error) {
	return k.sign(DomainTrustResult, body)
}

// SignStatus signs a status body (§4.7).
func (k *Key) SignStatus(body *wardenv1.ExecutorStatusBody) (*wardenv1.SignedDocument, error) {
	return k.sign(DomainStatus, body)
}

// sign is reachable only through the three typed methods above, so each
// domain is bound to its body type and nothing else can be signed (R36).
// The domain check stays as a second guard.
func (k *Key) sign(domain string, body proto.Message) (*wardenv1.SignedDocument, error) {
	switch domain {
	case DomainResult, DomainTrustResult, DomainStatus:
	default:
		return nil, fmt.Errorf("refusing to sign under domain %q", domain)
	}
	if body == nil || !body.ProtoReflect().IsValid() {
		return nil, errors.New("refusing to sign a nil body")
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal reply body: %w", err)
	}
	if len(b) == 0 {
		return nil, errors.New("refusing to sign an empty body")
	}
	msg := make([]byte, 0, len(domain)+1+len(b))
	msg = append(append(append(msg, domain...), 0), b...)
	id := k.keyID
	return &wardenv1.SignedDocument{KeyId: id[:], Body: b, Signature: ed25519.Sign(k.priv, msg)}, nil
}
