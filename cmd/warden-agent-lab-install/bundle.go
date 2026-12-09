package main

import (
	"errors"
	"fmt"
	"time"

	"github.com/nofal82/warden-agent/internal/identity"
)

// The enrollment bundle decoder moved to internal/identity (#108), which
// the production installer shares; the lab keeps its M1 rules on top.
const maxBundleBytes = identity.MaxEnrollBundleBytes

var (
	errBundle = identity.ErrEnrollBundle
	// errUnsafe: a file or directory fails an ownership, mode, type or
	// link check, so the installer changes nothing.
	errUnsafe = errors.New("lab-install: unsafe file or directory")
	// errExists: a file the installer would write already exists. A lab
	// reinstall is the manual root steps of agent-identity R30.
	errExists = errors.New("lab-install: target already exists")
)

type bundle = identity.EnrollBundle

// decodeBundle is the shared decoder plus the M1 rule: M1 has no manifest
// key, so a manifest cannot be verified, and the lab installer never
// stores unverified bytes (Nofal, 2026-11-09, PR #38).
func decodeBundle(data []byte, now time.Time) (*bundle, error) {
	b, err := identity.DecodeEnrollBundle(data, now)
	if err != nil {
		return nil, err
	}
	if b.Manifest != nil {
		b.Wipe()
		return nil, fmt.Errorf("%w: manifest not accepted in M1 (no manifest key)", errBundle)
	}
	return b, nil
}
