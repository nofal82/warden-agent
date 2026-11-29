//go:build wardentest

package ipcserver

import "time"

// ForTest lets an unprivileged test act as the root peer and run with
// short timeouts and a fake clock. Compiled only with -tags wardentest.
func (o Options) ForTest(rootUID, rootGID uint32, header, payload, write time.Duration, now func() time.Time) Options {
	o.rootUID, o.rootGID = rootUID, rootGID
	o.header, o.payload, o.write = header, payload, write
	o.now = now
	return o
}
