package main

// Failure and attack tests for R1's log ACL (issue #108 part 1b-ii;
// agent-packaging R1 bounds, AC28; Nofal's ruling on #140, 2026-12-16).
// Written before the implementation: against the stub of 3264d3d, whose
// checkLogACL and grantLogACL do nothing, every test here fails.
//
// The tests read and write the ACL xattrs directly (system.posix_acl_*,
// decoded by the small decoder below) and never run setfacl or getfacl
// (R18). The test user stands in for root and for warden-agent, so the
// "owned by another uid" refusal cannot be built without root and is
// left out (recorded decision).
//
// Recorded decision: "current group bits" in the expected entries means
// the effective group permission (group:: AND mask:: when an ACL with a
// mask exists, else the mode's group bits). A pre-existing base ACL whose
// mask is wider than group:: shows the mask as the mode's group bits;
// copying that into group:: would widen group access, which R1 forbids.
// Only the fuzz target reaches that case; it accepts a refusal there.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	logDirRel    = "var/log/nginx"
	logErrRel    = logDirRel + "/error.log"
	logAccRel    = logDirRel + "/access.log"
	xattrAccess  = "system.posix_acl_access"
	xattrDefault = "system.posix_acl_default"

	// POSIX ACL xattr format (linux/posix_acl_xattr.h), written out
	// independently of the implementation.
	tagUserObj  uint16 = 0x01
	tagUser     uint16 = 0x02
	tagGroupObj uint16 = 0x04
	tagGroup    uint16 = 0x08
	tagMask     uint16 = 0x10
	tagOther    uint16 = 0x20
	undefID     uint32 = 0xFFFFFFFF
	permR       uint16 = 4
	permRX      uint16 = 5
)

type aclEntry struct {
	tag, perm uint16
	id        uint32
}

func base(tag, perm uint16) aclEntry { return aclEntry{tag, perm, undefID} }

func encodeACL(es ...aclEntry) []byte {
	b := binary.LittleEndian.AppendUint32(nil, 2)
	for _, e := range es {
		b = binary.LittleEndian.AppendUint16(b, e.tag)
		b = binary.LittleEndian.AppendUint16(b, e.perm)
		b = binary.LittleEndian.AppendUint32(b, e.id)
	}
	return b
}

func decodeACL(b []byte) ([]aclEntry, bool) {
	if len(b) < 4 || (len(b)-4)%8 != 0 || binary.LittleEndian.Uint32(b) != 2 {
		return nil, false
	}
	var es []aclEntry
	for p := b[4:]; len(p) > 0; p = p[8:] {
		es = append(es, aclEntry{binary.LittleEndian.Uint16(p), binary.LittleEndian.Uint16(p[2:]), binary.LittleEndian.Uint32(p[4:])})
	}
	return es, true
}

// getxattr returns the attribute's bytes, or nil when it is absent.
func getxattr(t *testing.T, p, attr string) []byte {
	t.Helper()
	for {
		n, err := unix.Lgetxattr(p, attr, nil)
		if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.EOPNOTSUPP) {
			return nil
		}
		if err != nil {
			t.Fatalf("getxattr %s %s: %v", p, attr, err)
		}
		buf := make([]byte, n)
		m, err := unix.Lgetxattr(p, attr, buf)
		if errors.Is(err, unix.ERANGE) {
			continue
		}
		if err != nil {
			t.Fatalf("getxattr %s %s: %v", p, attr, err)
		}
		return buf[:m]
	}
}

func (w *world) setACL(rel, attr string, es ...aclEntry) {
	w.t.Helper()
	if err := unix.Setxattr(w.path(rel), attr, encodeACL(es...), 0); err != nil {
		w.t.Fatalf("set %s on %s: %v", attr, rel, err)
	}
}

// aclSnapshot holds both ACL xattrs of every path under root.
func aclSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		out[p] = fmt.Sprintf("%x|%x", getxattr(t, p, xattrAccess), getxattr(t, p, xattrDefault))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func assertACLsUnchanged(t *testing.T, before, after map[string]string) {
	t.Helper()
	for _, p := range slices.Sorted(maps.Keys(after)) {
		if b, ok := before[p]; ok && b != after[p] {
			t.Errorf("ACL xattrs of %s changed: %s -> %s", p, b, after[p])
		}
	}
}

func wantDirAccess(u, g, o uint16, uid uint32) []aclEntry {
	return []aclEntry{base(tagUserObj, u), {tagUser, permRX, uid}, base(tagGroupObj, g), base(tagMask, g|permRX), base(tagOther, o)}
}

func wantDirDefault(u, g uint16, uid uint32) []aclEntry {
	return []aclEntry{base(tagUserObj, u), {tagUser, permR, uid}, base(tagGroupObj, g&permR), base(tagMask, permR), base(tagOther, 0)}
}

func wantFileAccess(u, g, o uint16, uid uint32) []aclEntry {
	return []aclEntry{base(tagUserObj, u), {tagUser, permR, uid}, base(tagGroupObj, g), base(tagMask, g|permR), base(tagOther, o)}
}

func (w *world) wantACL(t *testing.T, rel, attr string, want []aclEntry) {
	t.Helper()
	raw := getxattr(t, w.path(rel), attr)
	if want == nil {
		if raw != nil {
			t.Errorf("%s carries %s %x, want none", rel, attr, raw)
		}
		return
	}
	got, ok := decodeACL(raw)
	if !ok || !slices.Equal(got, want) {
		t.Errorf("%s %s = %+v (raw %x)\nwant %+v", rel, attr, got, raw, want)
	}
}

// checkInherited is AC28 for a file created in the directory after the
// ACL is set: not world-readable, effective group no more than the
// directory's group bits and r--, the agent's r-- entry inherited, no
// other named entry, readable. The mode's group bits show the mask, not
// the group entry, so the effective group is group:: AND mask::.
func (w *world) checkInherited(t *testing.T, rel string, dirGroup uint16) {
	t.Helper()
	fi, err := os.Lstat(w.path(rel))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o007 != 0 {
		t.Errorf("%s created after the ACL has mode %04o: world-readable (AC28)", rel, fi.Mode().Perm())
	}
	es, ok := decodeACL(getxattr(t, w.path(rel), xattrAccess))
	if !ok {
		t.Fatalf("%s created after the ACL carries no access ACL: the default entry was not inherited", rel)
	}
	var named []aclEntry
	group, mask := uint16(7), uint16(7)
	for _, e := range es {
		switch e.tag {
		case tagUser, tagGroup:
			named = append(named, e)
		case tagGroupObj:
			group = e.perm
		case tagMask:
			mask = e.perm
		case tagOther:
			if e.perm != 0 {
				t.Errorf("%s other:: = %o, want --- (AC28)", rel, e.perm)
			}
		}
	}
	if want := []aclEntry{{tagUser, permR, uint32(w.agentUID)}}; !slices.Equal(named, want) { // #nosec G115 -- os.Getuid
		t.Errorf("%s named entries = %+v, want exactly %+v", rel, named, want)
	}
	if eff := group & mask; eff&^dirGroup != 0 || eff&^permR != 0 {
		t.Errorf("%s effective group %o is more than the directory's group bits %o or r-- (AC28)", rel, eff, dirGroup)
	}
	if _, err := os.ReadFile(w.path(rel)); err != nil { // #nosec G304 -- the test's own temporary root
		t.Errorf("the agent cannot read %s: %v", rel, err)
	}
}

// recordSetxattr is env.setxattr: it records each call's path (relative
// to root) and attribute, fails call failAt (1-based; 0 never fails) and
// passes every other call to unix.Fsetxattr, rollback calls included.
func (w *world) recordSetxattr(calls *[]string, failAt int) func(int, string, []byte, int) error {
	return func(fd int, attr string, data []byte, flags int) error {
		p, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
		if err == nil {
			p, err = filepath.Rel(w.root, p)
		}
		if err != nil {
			p = fmt.Sprintf("fd %d (%v)", fd, err)
		}
		*calls = append(*calls, p+" "+attr)
		if len(*calls) == failAt {
			return fmt.Errorf("FAKE-SETXATTR-FAILURE at call %d: %w", failAt, unix.EIO)
		}
		return unix.Fsetxattr(fd, attr, data, flags)
	}
}

var grantOrder = []string{logDirRel + " " + xattrAccess, logDirRel + " " + xattrDefault, logErrRel + " " + xattrAccess}

func (w *world) remove(rel string) {
	w.t.Helper()
	if err := os.RemoveAll(w.path(rel)); err != nil {
		w.t.Fatal(err)
	}
}

// Case L1 (R1, AC28): a full install sets exactly the three ACLs, in
// order, through env.setxattr, and nothing else: /var/log, access.log
// and every other file get no entry; every pre-existing file keeps its
// mode, owner, group and content; afterWrite never sees a log path.
func TestInstallSetsLogACL(t *testing.T) {
	t.Parallel()
	w := newWorld(t).build()
	w.write(logDirRel+"/error.log.1", []byte("FAKE-ROTATED-ERROR-LOG\n"), 0o640)
	uid := uint32(w.agentUID) // #nosec G115 -- os.Getuid
	e := w.env()
	var calls []string
	e.setxattr = w.recordSetxattr(&calls, 0)
	e.afterWrite = func(rel string) error {
		if strings.HasPrefix(rel, "var/log") {
			t.Errorf("afterWrite(%s): ACLs are not phase B file entries", rel)
		}
		return nil
	}
	pre, preACL := snapshot(t, w.root), aclSnapshot(t, w.root)
	if _, stderr, err := w.runB(t, e); err != nil {
		t.Fatalf("install = %v (stderr %q)", err, stderr)
	}
	created := phaseBDiff(t, w.root, pre, snapshot(t, w.root), enrollRel)
	if want := slices.Sorted(maps.Keys(w.wantTree(t))); !slices.Equal(created, want) {
		t.Errorf("created %q\nwant      %q", created, want)
	}
	if !slices.Equal(calls, grantOrder) {
		t.Errorf("setxattr calls %q\nwant %q", calls, grantOrder)
	}
	w.wantACL(t, logDirRel, xattrAccess, wantDirAccess(7, 5, 5, uid))
	w.wantACL(t, logDirRel, xattrDefault, wantDirDefault(7, 5, uid))
	w.wantACL(t, logErrRel, xattrAccess, wantFileAccess(6, 4, 0, uid))
	post := aclSnapshot(t, w.root)
	for p, b := range preACL {
		if _, gone := post[p]; !gone {
			continue // the enrollment bundle, removed by R27
		}
		if rel, _ := filepath.Rel(w.root, p); rel != logDirRel && rel != logErrRel && post[p] != b {
			t.Errorf("%s ACL changed: only %s and %s get entries", rel, logDirRel, logErrRel)
		}
	}
	for _, rel := range []string{"var/log", logAccRel, logDirRel + "/error.log.1"} {
		w.wantACL(t, rel, xattrAccess, nil)
		w.wantACL(t, rel, xattrDefault, nil)
	}
}

// Case L2 (AC28): a file root creates in the directory after install,
// with umask 022 and mode 0666, is not world-readable, has no more group
// right than the directory and carries the agent's r-- entry. Not
// parallel: the umask is process-wide.
func TestLogACLNewFileNotWorldReadable(t *testing.T) {
	w := newWorld(t).build()
	if _, stderr, err := w.runB(t, w.env()); err != nil {
		t.Fatalf("install = %v (stderr %q)", err, stderr)
	}
	old := unix.Umask(0o022)
	defer unix.Umask(old)
	rel := logDirRel + "/created-after.log"
	f, err := os.Create(w.path(rel))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("FAKE-NEW-LOG\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	w.checkInherited(t, rel, 5)
}

// Cases L3–L4 (R1 rotation bound, AC28): one simulated logrotate
// (rename, create 0640, chmod 0640). The new error.log carries the
// agent's r-- entry and is not world-readable; the rotated one keeps its
// entry; /var/log gets none. A Rocky-like 0711 directory gets
// default:group::--- and new files no group read.
func TestLogACLSurvivesRotation(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		mode os.FileMode
	}{{"ubuntu 0755", 0o755}, {"rocky-like 0711", 0o711}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t).build()
			w.mkdir(logDirRel, c.mode)
			uid := uint32(w.agentUID) // #nosec G115 -- os.Getuid
			u, g, o := uint16(c.mode>>6&7), uint16(c.mode>>3&7), uint16(c.mode&7)
			if _, stderr, err := w.runB(t, w.env()); err != nil {
				t.Fatalf("install = %v (stderr %q)", err, stderr)
			}
			w.wantACL(t, logDirRel, xattrAccess, wantDirAccess(u, g, o, uid))
			w.wantACL(t, logDirRel, xattrDefault, wantDirDefault(u, g, uid))
			w.rename(logErrRel, logErrRel+".1")
			f, err := os.OpenFile(w.path(logErrRel), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640) // #nosec G302 G304 -- logrotate's "create 0640", in the test's own temporary root
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteString("FAKE-NGINX-ERROR-LOG after rotation\n"); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(w.path(logErrRel), 0o640); err != nil { // #nosec G302 -- logrotate's "create 0640"
				t.Fatal(err)
			}
			w.checkInherited(t, logErrRel, g)
			w.wantACL(t, logErrRel+".1", xattrAccess, wantFileAccess(6, 4, 0, uid))
			w.wantACL(t, "var/log", xattrAccess, nil)
			w.wantACL(t, "var/log", xattrDefault, nil)
		})
	}
}

// Cases L5–L9 (R1, recorded decisions): accepted layouts. /var/log may be
// group-writable (Ubuntu root:syslog 0775); an absent error.log gets no
// entry and is never created, and a later one inherits; a base-only ACL
// (no named entry) is overwritten, so a reinstall after §5.4 step 5 works.
func TestInstallLogACLAccepted(t *testing.T) {
	t.Parallel()
	baseDir := []aclEntry{base(tagUserObj, 7), base(tagGroupObj, 5), base(tagMask, 5), base(tagOther, 5)}
	for _, c := range []struct {
		name    string
		after   func(*world)
		errLogs bool // error.log exists
	}{
		{"var/log 0775 group-writable", func(w *world) {
			if fi, err := os.Lstat(w.path("var/log")); err != nil || fi.Mode().Perm() != 0o775 {
				w.t.Errorf("fixture var/log is not 0775: %v", err)
			}
		}, true},
		{"var/log 0755", func(w *world) { w.mkdir("var/log", 0o755) }, true},
		{"error.log absent", func(w *world) { w.remove(logErrRel) }, false},
		{"base-only ACLs on the directory", func(w *world) {
			w.setACL(logDirRel, xattrAccess, baseDir...)
			w.setACL(logDirRel, xattrDefault, base(tagUserObj, 7), base(tagGroupObj, 5), base(tagOther, 5))
		}, true},
		{"base-only ACL on error.log", func(w *world) {
			w.setACL(logErrRel, xattrAccess, base(tagUserObj, 6), base(tagGroupObj, 4), base(tagMask, 4), base(tagOther, 0))
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t).build()
			c.after(w)
			uid := uint32(w.agentUID) // #nosec G115 -- os.Getuid
			if _, stderr, err := w.runB(t, w.env()); err != nil {
				t.Fatalf("install = %v (stderr %q)", err, stderr)
			}
			w.wantACL(t, logDirRel, xattrAccess, wantDirAccess(7, 5, 5, uid))
			w.wantACL(t, logDirRel, xattrDefault, wantDirDefault(7, 5, uid))
			w.wantACL(t, "var/log", xattrAccess, nil)
			if c.errLogs {
				w.wantACL(t, logErrRel, xattrAccess, wantFileAccess(6, 4, 0, uid))
				return
			}
			if _, err := os.Lstat(w.path(logErrRel)); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("install created error.log: %v", err)
			}
			w.write(logErrRel, []byte("FAKE-NGINX-ERROR-LOG\n"), 0o640)
			w.checkInherited(t, logErrRel, 5)
		})
	}
}

// Cases L10–L14 (R1 "if an entry cannot be set, the install fails",
// R19, R33): setxattr fails at call k. Every xattr changed before is
// restored byte for byte (or removed), install returns errACL, nothing
// else is written, the bundle stays and stderr says it holds a live token.
func TestInstallLogACLRollback(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		after  func(*world)
		failAt int
		order  []string
	}{
		{"fail directory access", nil, 1, grantOrder},
		{"fail directory default", nil, 2, grantOrder},
		{"fail error.log", nil, 3, grantOrder},
		{"base-only directory ACL restored", func(w *world) {
			w.setACL(logDirRel, xattrAccess, base(tagUserObj, 7), base(tagGroupObj, 5), base(tagMask, 5), base(tagOther, 5))
			w.setACL(logDirRel, xattrDefault, base(tagUserObj, 7), base(tagGroupObj, 5), base(tagOther, 5))
		}, 3, grantOrder},
		{"error.log absent, fail default", func(w *world) { w.remove(logErrRel) }, 2, grantOrder[:2]},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t).build()
			if c.after != nil {
				c.after(w)
			}
			bundle := readFile(t, w.path(enrollRel))
			e := w.env()
			var calls []string
			e.setxattr = w.recordSetxattr(&calls, c.failAt)
			pre, preACL := snapshot(t, w.root), aclSnapshot(t, w.root)
			_, stderr, err := w.runB(t, e)
			if !errors.Is(err, errACL) {
				t.Errorf("install with setxattr failing at call %d = %v, want errACL", c.failAt, err)
			}
			if len(calls) < c.failAt || !slices.Equal(calls[:c.failAt], c.order[:c.failAt]) {
				t.Errorf("setxattr calls %q, want to start with %q", calls, c.order[:c.failAt])
			}
			assertUnchanged(t, pre, snapshot(t, w.root))
			assertACLsUnchanged(t, preACL, aclSnapshot(t, w.root))
			w.assertStopped(t, stderr, bundle, unitRels...)
		})
	}
}

// runNoHang is w.run with a deadline: an error.log FIFO opened without
// O_NONBLOCK or O_PATH would block install forever.
func (w *world) runNoHang(t *testing.T) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- w.run(t) }()
	select {
	case err := <-done:
		return err
	case <-time.After(30 * time.Second):
	}
	if fd, err := unix.Open(w.path(logErrRel), unix.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
		closeFD(fd)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	t.Fatal("install blocked on the log directory (FIFO opened for reading?)")
	return nil
}

// Cases L15–L32 (R1 bounds, R19; recorded decisions): phase A refuses,
// with the tree and every ACL xattr unchanged.
func TestInstallLogACLRefusals(t *testing.T) {
	t.Parallel()
	other := func(w *world) uint32 { return uint32(w.agentUID + 100) }    // #nosec G115 -- os.Getuid + 100
	otherGID := func(w *world) uint32 { return uint32(w.agentGID + 100) } // #nosec G115 -- os.Getgid + 100
	agent := func(w *world) uint32 { return uint32(w.agentUID) }          // #nosec G115 -- os.Getuid
	namedUser := func(attr string, id func(*world) uint32) func(*world) {
		return func(w *world) {
			perm := permRX
			if attr == xattrDefault {
				perm = permR
			}
			w.setACL(logDirRel, attr, base(tagUserObj, 7), aclEntry{tagUser, perm, id(w)}, base(tagGroupObj, 5), base(tagMask, perm), base(tagOther, 5&perm))
		}
	}
	// The directory keeps 0755 and error.log 0640 under the named group.
	namedGroup := func(rel, attr string) func(*world) {
		return func(w *world) {
			u, g, o := uint16(6), permR, uint16(0)
			if rel == logDirRel {
				u, g, o = 7, permRX, permRX
			}
			w.setACL(rel, attr, base(tagUserObj, u), base(tagGroupObj, g), aclEntry{tagGroup, permR, otherGID(w)}, base(tagMask, g), base(tagOther, o))
		}
	}
	for _, c := range []struct {
		name  string
		after func(*world)
		want  error
	}{
		{"nginx directory absent", func(w *world) { w.remove(logDirRel) }, errUnsafe},
		{"nginx directory a symlink", func(w *world) {
			w.rename(logDirRel, "var/log/other")
			w.symlink("other", logDirRel)
		}, errUnsafe},
		{"nginx a regular file", func(w *world) {
			w.remove(logDirRel)
			w.write(logDirRel, []byte("FAKE-NOT-A-DIRECTORY"), 0o644)
		}, errUnsafe},
		{"var/log a symlink", func(w *world) {
			w.rename("var/log", "var/log-real")
			w.symlink("log-real", "var/log")
		}, errUnsafe},
		{"nginx group-writable", func(w *world) { w.mkdir(logDirRel, 0o775) }, errUnsafe},
		{"nginx other-writable", func(w *world) { w.mkdir(logDirRel, 0o757) }, errUnsafe},
		{"var/log other-writable", func(w *world) { w.mkdir("var/log", 0o777) }, errUnsafe},
		{"error.log symlink to etc/shadow", func(w *world) {
			w.remove(logErrRel)
			w.symlink(w.path("etc/shadow"), logErrRel)
		}, errUnsafe},
		{"error.log a directory", func(w *world) {
			w.remove(logErrRel)
			w.mkdir(logErrRel, 0o755)
		}, errUnsafe},
		{"error.log two hard links", func(w *world) {
			if err := os.Link(w.path(logErrRel), w.path("var/log/error.log.hard")); err != nil {
				w.t.Fatal(err)
			}
		}, errUnsafe},
		{"error.log a FIFO", func(w *world) {
			w.remove(logErrRel)
			if err := unix.Mkfifo(w.path(logErrRel), 0o640); err != nil {
				w.t.Fatal(err)
			}
		}, errUnsafe},
		{"directory access ACL names another user", namedUser(xattrAccess, other), errACL},
		{"directory access ACL names the agent already", namedUser(xattrAccess, agent), errACL},
		{"directory default ACL names another user", namedUser(xattrDefault, other), errACL},
		{"directory access ACL names a group", namedGroup(logDirRel, xattrAccess), errACL},
		{"directory default ACL names a group", namedGroup(logDirRel, xattrDefault), errACL},
		{"error.log ACL names a group", namedGroup(logErrRel, xattrAccess), errACL},
		{"error.log ACL names another user", func(w *world) {
			w.setACL(logErrRel, xattrAccess, base(tagUserObj, 6), aclEntry{tagUser, permR, other(w)}, base(tagGroupObj, 4), base(tagMask, 4), base(tagOther, 0))
		}, errACL},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t).build()
			c.after(w)
			preACL := aclSnapshot(t, w.root)
			if err := w.runNoHang(t); !errors.Is(err, c.want) {
				t.Errorf("install = %v, want %v", err, c.want)
			}
			assertACLsUnchanged(t, preACL, aclSnapshot(t, w.root))
		})
	}
}

// FuzzLogACLExistingXattr (R1, AC28): any access ACL the kernel accepts
// on the directory before install. Install either refuses with the tree
// and every ACL unchanged, or succeeds with exactly the expected entries;
// it never succeeds over a named entry or a writable directory.
func FuzzLogACLExistingXattr(f *testing.F) {
	uid := uint32(os.Getuid()) // #nosec G115 -- os.Getuid
	for _, s := range [][]aclEntry{
		{base(tagUserObj, 7), base(tagGroupObj, 5), base(tagOther, 5)},
		{base(tagUserObj, 7), base(tagGroupObj, 5), base(tagMask, 5), base(tagOther, 5)},
		{base(tagUserObj, 7), base(tagGroupObj, 0), base(tagMask, 5), base(tagOther, 5)}, // mask wider than group::
		{base(tagUserObj, 7), base(tagGroupObj, 7), base(tagMask, 5), base(tagOther, 5)},
		{base(tagUserObj, 7), {tagUser, 7, uid + 100}, base(tagGroupObj, 5), base(tagMask, 7), base(tagOther, 5)},
		{base(tagUserObj, 7), {tagUser, permRX, uid}, base(tagGroupObj, 5), base(tagMask, 5), base(tagOther, 5)},
		{base(tagUserObj, 7), base(tagGroupObj, 5), {tagGroup, 7, 0}, base(tagMask, 7), base(tagOther, 5)},
		{base(tagUserObj, 7), base(tagGroupObj, 7), base(tagOther, 5)},
		{base(tagUserObj, 7), base(tagGroupObj, 5), base(tagOther, 7)},
		{base(tagUserObj, 7), base(tagGroupObj, 0), base(tagOther, 0)},
	} {
		f.Add(encodeACL(s...))
	}
	f.Add([]byte{})
	f.Add([]byte{2, 0, 0, 0})
	f.Add(append([]byte{1, 0, 0, 0}, encodeACL(base(tagUserObj, 7))[4:]...))
	f.Fuzz(func(t *testing.T, raw []byte) {
		w := newWorld(t).build()
		dir := w.path(logDirRel)
		t.Cleanup(func() { _ = os.Chmod(dir, 0o755) }) // #nosec G302 -- lets TempDir cleanup remove the tree
		if err := unix.Setxattr(dir, xattrAccess, raw, 0); err != nil {
			t.Skipf("the kernel refuses this ACL: %v", err)
		}
		fi, err := os.Lstat(dir)
		if err != nil {
			t.Fatal(err)
		}
		mode := uint16(fi.Mode().Perm()) // #nosec G115 -- Perm() is at most 0o777
		if mode&0o500 != 0o500 {
			t.Skip("the owner can no longer list the directory, so the tree cannot be compared")
		}
		u, g, o := mode>>6&7, mode>>3&7, mode&7
		named := false
		if es, ok := decodeACL(getxattr(t, dir, xattrAccess)); ok {
			group, mask, hasMask := uint16(0), uint16(0), false
			for _, e := range es {
				switch e.tag {
				case tagUser, tagGroup:
					named = true
				case tagGroupObj:
					group = e.perm
				case tagMask:
					mask, hasMask = e.perm, true
				}
			}
			if hasMask {
				g = group & mask
			}
		}
		pre, preACL := snapshot(t, w.root), aclSnapshot(t, w.root)
		var out bytes.Buffer
		err = install(w.env(), w.args(), &out, &out)
		w.assertNoSecret(t, out.String())
		if err != nil {
			assertUnchanged(t, pre, snapshot(t, w.root))
			assertACLsUnchanged(t, preACL, aclSnapshot(t, w.root))
			return
		}
		if named {
			t.Error("installed over a pre-existing named ACL entry (recorded decision: errACL)")
		}
		if mode&0o022 != 0 {
			t.Errorf("installed with a group- or other-writable log directory (mode %04o)", mode)
		}
		w.wantACL(t, logDirRel, xattrAccess, wantDirAccess(u, g, o, uid))
		w.wantACL(t, logDirRel, xattrDefault, wantDirDefault(u, g, uid))
		w.wantACL(t, logErrRel, xattrAccess, wantFileAccess(6, 4, 0, uid))
	})
}

// Review follow-ups (security-reviewer, #108 1b-ii).
func TestLogACLReviewCases(t *testing.T) {
	t.Parallel()
	uid := uint32(os.Getuid()) // #nosec G115 -- a uid
	// A base-only ACL whose group:: (rw-) is wider than its mask (r--):
	// the group's effective right is r--, and the new ACL gives it no more.
	t.Run("group wider than mask", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t).build()
		w.setACL(logDirRel, xattrAccess, base(aclUserObj, 7), base(aclGroupObj, 6), base(aclMask, 4), base(aclOther, 5))
		if _, stderr, err := w.runB(t, w.env()); err != nil {
			t.Fatalf("install = %v (stderr %q)", err, stderr)
		}
		w.wantACL(t, logDirRel, xattrAccess, wantDirAccess(7, 4, 5, uid))
		w.wantACL(t, logDirRel, xattrDefault, wantDirDefault(7, 4, uid))
	})
	// A phase B step that fails after the grant leaves the entries for
	// the §5.4a cleanup, and stderr says so.
	t.Run("phase B fails after the grant", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t).build()
		e := w.env()
		e.afterWrite = func(rel string) error {
			if rel == "usr/local/libexec/warden" {
				return errors.New("injected stop")
			}
			return nil
		}
		_, stderr, err := w.runB(t, e)
		if !errors.Is(err, errWrite) {
			t.Fatalf("install = %v, want errWrite", err)
		}
		w.wantACL(t, logDirRel, xattrAccess, wantDirAccess(7, 5, 5, uid))
		if !strings.Contains(stderr, "ACL") || !strings.Contains(stderr, "5.4a") {
			t.Errorf("stderr does not name the ACL cleanup: %q", stderr)
		}
	})
	// A subdirectory created after the grant inherits mask::r-- and
	// other::---.
	t.Run("new subdirectory", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t).build()
		if _, stderr, err := w.runB(t, w.env()); err != nil {
			t.Fatalf("install = %v (stderr %q)", err, stderr)
		}
		if err := os.Mkdir(w.path(logDirRel+"/sub"), 0o755); err != nil { // #nosec G301 -- the umask-022 case under test
			t.Fatal(err)
		}
		fi, err := os.Stat(w.path(logDirRel + "/sub"))
		if err != nil || fi.Mode().Perm()&0o007 != 0 || fi.Mode().Perm()&0o070 > 0o040 {
			t.Errorf("new subdirectory mode = %v, %v; want no other bits and group no more than r", fi.Mode(), err)
		}
	})
}
