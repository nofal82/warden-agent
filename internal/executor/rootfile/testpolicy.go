//go:build wardentest

package rootfile

// ForTest builds a policy for an unprivileged test: only root can create
// root-owned files, so tests use their own uid and a temporary top
// directory. This file is compiled only with -tags wardentest, which the
// release build never sets, so the shipped executor cannot build any policy
// but Production.
func ForTest(uid uint32, top string) Policy { return Policy{uid: uid, top: top} }
