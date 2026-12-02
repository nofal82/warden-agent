// Package primitives holds the executor's typed primitives (typed-action-
// catalog.md) and the registry the executor dispatches through. A request
// whose primitive is not registered is refused before anything is
// recorded (action-envelope check 20). This is the only package where
// os/exec is allowed, and only in a primitive's fixed implementation.
package primitives
