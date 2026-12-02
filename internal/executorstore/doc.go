// Package store is the executor's replay and idempotency store
// (action-envelope §4.4): one ActionRecord per action_id under by-action/,
// one KeyRecord per idempotency key under by-key/, and the watermark. It
// survives restarts and reboots. Every file is checked and strictly decoded
// before use; a record that exists but fails a check counts as used, never
// as absent (R27), and the store never repairs, rewrites or deletes such a
// file. The caller holds the R34a lock and the R20 mutex for every call.
package store
