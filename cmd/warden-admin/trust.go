package main

import (
	"errors"
	"time"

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
// the enrollment bundle's controlplane_ca.
func verifyTrust(f bundleFiles, a installArgs, controlPlaneCA []byte, arch string, now time.Time) (*verifiedTrust, error) {
	_, _, _, _, _ = f, a, controlPlaneCA, arch, now
	return nil, errRootKey
}
