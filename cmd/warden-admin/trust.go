package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/identity"
	"github.com/nofal82/warden-agent/internal/trustdoc"
)

// Install-bundle file names. The binaries are §4.1's; the five trust
// files are provisional (Nofal, 2026-12-07, #108) until the spec names
// them.
const (
	fileRootKey    = "root-key.pub"    // canonical PEM, signing-and-updates §4.3
	fileKeyset     = "keyset.signed"   // SignedDocument, kind keyset
	fileCatalog    = "catalog.signed"  // SignedDocument, kind catalog
	fileRelease    = "release.signed"  // SignedDocument, kind release
	fileReleaseKey = "release-key.der" // 91-byte DER, signing-and-updates §4.3
)

// binaryNames are the install-bundle names of §4.1 for arch.
func binaryNames(arch string) []string {
	return []string{"warden-agent-" + arch, "warden-executor-" + arch, "warden-admin-" + arch}
}

// Refusals of R21, one per step, so the message names the failed check.
var (
	errRootKey      = errors.New("warden-admin: R21 step 1: root public key does not match --root-key-fingerprint")
	errKeyset       = errors.New("warden-admin: R21 step 2: keyset does not verify or is below --min-keyset-sequence")
	errControlPlane = errors.New("warden-admin: R21 step 3: controlplane_ca is not carried by the keyset at now")
	errReleaseKey   = errors.New("warden-admin: R21 step 4: release-key.der is not a release key of the keyset")
	errCatalog      = errors.New("warden-admin: R21 step 5: catalog does not verify or is below --min-catalog-sequence")
	errRelease      = errors.New("warden-admin: R21 step 5: release does not verify or is below --min-release-sequence")
	errBinary       = errors.New("warden-admin: R21 step 6: a binary does not match the release document")
)

// bundleFiles are the install-bundle files, each read exactly once
// (R21a). Binaries is keyed by its install-bundle name.
type bundleFiles struct {
	RootKey, Keyset, Catalog, Release, ReleaseKey []byte
	Binaries                                      map[string][]byte
}

// verifiedTrust is what R21 accepted; phase B (1b) writes exactly these
// bytes.
type verifiedTrust struct {
	Keyset  *trustdoc.Keyset
	Catalog *trustdoc.VerifiedCatalog
	Release *trustdoc.VerifiedRelease
}

// verifyTrust runs R21 steps 1–6 in order. controlPlaneCA is the DER of
// the enrollment bundle's controlplane_ca. Nothing a bundle carries is
// trusted before the step that checks it.
func verifyTrust(f bundleFiles, a installArgs, controlPlaneCA []byte, arch string, now time.Time) (*verifiedTrust, error) {
	// Step 1: the root key is trusted only through the argument (R10a).
	root, fp, err := trustdoc.ParseRootKeyPEM(f.RootKey)
	if err != nil || subtle.ConstantTimeCompare(fp[:], a.RootKeyFingerprint[:]) != 1 {
		return nil, errRootKey
	}
	// Step 2.
	ks, err := trustdoc.VerifyKeyset(f.Keyset, root)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errKeyset, err)
	}
	if ks.Sequence() < a.MinKeyset {
		return nil, fmt.Errorf("%w: sequence %d below the minimum %d", errKeyset, ks.Sequence(), a.MinKeyset)
	}
	// Step 3 (agent-identity R10b item 1).
	if !caCarried(ks, controlPlaneCA, now) {
		return nil, errControlPlane
	}
	// Step 4: release-key.der is never trusted on its own; it must be
	// byte-equal to a release key inside the verified keyset (Nofal,
	// 2026-12-07, #108; agent-identity R10b item 2).
	if !ks.HasReleaseKey(f.ReleaseKey) {
		return nil, errReleaseKey
	}
	// Step 5 (signing-and-updates R15a: BELOW_MINIMUM otherwise).
	cat, err := trustdoc.VerifyCatalog(f.Catalog, ks)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errCatalog, err)
	}
	if cat.Sequence() < a.MinCatalog {
		return nil, fmt.Errorf("%w: sequence %d below the minimum %d", errCatalog, cat.Sequence(), a.MinCatalog)
	}
	rel, err := trustdoc.VerifyRelease(f.Release, ks)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errRelease, err)
	}
	if rel.Sequence() < a.MinRelease {
		return nil, fmt.Errorf("%w: sequence %d below the minimum %d", errRelease, rel.Sequence(), a.MinRelease)
	}
	// Step 6, every binary including warden-admin (AC24).
	if err := checkBinaries(f.Binaries, rel, arch); err != nil {
		return nil, err
	}
	return &verifiedTrust{Keyset: ks, Catalog: cat, Release: rel}, nil
}

// caCarried is agent-identity R10b item 1, with the agent's own rule
// (identity.TrustedControlPlaneCAs), so the installer and the agent
// cannot disagree on validity. The entry type is converted because
// trustdoc, which the executor links, must not import identity.
func caCarried(ks *trustdoc.Keyset, der []byte, now time.Time) bool {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return false
	}
	var entries []identity.CAEntry
	for _, e := range ks.ControlPlaneCAs() {
		entries = append(entries, identity.CAEntry{Fingerprint: e.Fingerprint, NotBefore: e.NotBefore, NotAfter: e.NotAfter})
	}
	trusted, err := identity.TrustedControlPlaneCAs([]*x509.Certificate{cert}, entries, now)
	return err == nil && len(trusted) == 1
}

// components maps the §4.1 install-bundle name prefix to its artifact
// component (signing-and-updates §4.7).
var components = []struct {
	prefix string
	c      wardenv1.ArtifactComponent
}{
	{"warden-agent-", wardenv1.ArtifactComponent_ARTIFACT_COMPONENT_AGENT},
	{"warden-executor-", wardenv1.ArtifactComponent_ARTIFACT_COMPONENT_EXECUTOR},
	{"warden-admin-", wardenv1.ArtifactComponent_ARTIFACT_COMPONENT_ADMIN_TOOL},
}

// checkBinaries is R21 step 6: each binary for arch has the size and
// SHA-256 of its release entry.
func checkBinaries(bins map[string][]byte, rel *trustdoc.VerifiedRelease, arch string) error {
	a, ok := map[string]wardenv1.ArtifactArch{"amd64": wardenv1.ArtifactArch_ARTIFACT_ARCH_AMD64, "arm64": wardenv1.ArtifactArch_ARTIFACT_ARCH_ARM64}[arch]
	if !ok {
		return fmt.Errorf("%w: unsupported architecture", errBinary)
	}
	for _, c := range components {
		name := c.prefix + arch
		data, have := bins[name]
		if !have {
			return fmt.Errorf("%w: %s missing", errBinary, name)
		}
		entry := findArtifact(rel, c.c, a)
		sum := sha256.Sum256(data)
		if entry == nil || entry.GetSize() != uint64(len(data)) || subtle.ConstantTimeCompare(sum[:], entry.GetSha256()) != 1 {
			return fmt.Errorf("%w: %s", errBinary, name)
		}
	}
	return nil
}

func findArtifact(rel *trustdoc.VerifiedRelease, c wardenv1.ArtifactComponent, a wardenv1.ArtifactArch) *wardenv1.Artifact {
	for _, x := range rel.Body.GetArtifacts() {
		if x.GetComponent() == c && x.GetArch() == a {
			return x
		}
	}
	return nil
}
