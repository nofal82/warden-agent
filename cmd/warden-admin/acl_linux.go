package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// errACL: an R1 log ACL entry cannot be read or set; the install fails
// and never falls back to a group (R1, AC28).
var errACL = errors.New("warden-admin: log ACL")

// R1's M2 directory list and file rule (agent-packaging §10 OQ8): the
// directory gets r-x and the default entry; only error.log gets a file
// entry.
const (
	logDirPath  = "/var/log/nginx"
	logFileName = "error.log"
)

// POSIX ACL xattrs (the kernel's posix_acl_xattr format): a le32
// version 2 header, then 8-byte entries (le16 tag, le16 perm, le32 id)
// sorted by tag then id.
const (
	aclXattrAccess  = "system.posix_acl_access"
	aclXattrDefault = "system.posix_acl_default"
	aclVersion      = 2
	aclUserObj      = 0x01
	aclUser         = 0x02
	aclGroupObj     = 0x04
	aclGroup        = 0x08
	aclMask         = 0x10
	aclOther        = 0x20
	aclNoID         = 0xFFFFFFFF
	maxACLBytes     = 4 + 8*64 // far above any ACL this tool accepts
	aclPermR        = 4
	aclPermRX       = 5
)

type posixACLEntry struct {
	tag, perm uint16
	id        uint32
}

func marshalACL(entries ...posixACLEntry) []byte {
	b := binary.LittleEndian.AppendUint32(nil, aclVersion)
	for _, e := range entries {
		b = binary.LittleEndian.AppendUint16(b, e.tag)
		b = binary.LittleEndian.AppendUint16(b, e.perm)
		b = binary.LittleEndian.AppendUint32(b, e.id)
	}
	return b
}

// namedEntry reports whether an existing ACL has a named user or group
// entry, which this tool would otherwise drop; malformed bytes count as
// one (fail closed).
func namedEntry(b []byte) bool {
	if len(b) < 4 || (len(b)-4)%8 != 0 || binary.LittleEndian.Uint32(b) != aclVersion {
		return true
	}
	for i := 4; i < len(b); i += 8 {
		if t := binary.LittleEndian.Uint16(b[i:]); t == aclUser || t == aclGroup {
			return true
		}
	}
	return false
}

// readACL returns an fd's ACL xattr, or nil when it has none.
func readACL(fd int, attr string) ([]byte, error) {
	buf := make([]byte, maxACLBytes)
	n, err := unix.Fgetxattr(fd, attr, buf)
	switch {
	case errors.Is(err, unix.ENODATA):
		return nil, nil
	case errors.Is(err, unix.ERANGE):
		return nil, fmt.Errorf("%w: %s is larger than %d bytes", errACL, attr, maxACLBytes)
	case err != nil:
		return nil, fmt.Errorf("%w: read %s: %w", errACL, attr, err)
	}
	return buf[:n], nil
}

// checkLogACL is R1's phase A check: /var/log/nginx opened one component
// at a time without following a symlink (/var/log may be group-writable:
// Ubuntu ships it root:syslog 0775), owned by root and not group- or
// other-writable; error.log, when present, a regular file with one link.
// An ACL that already has a named entry refuses. The descriptors are kept
// for phase B.
func checkLogACL(e env, s *installState) error {
	varFD, err := openPath(e, "/var")
	if err != nil {
		return err
	}
	defer closeFD(varFD)
	logFD, err := openDir(varFD, "log", "/var/log", e.rootUID, 0o002)
	if err != nil {
		return err
	}
	defer closeFD(logFD)
	if s.fd.logDir, err = openDir(logFD, "nginx", logDirPath, e.rootUID, noGroupOtherWrite); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s does not exist, so R1's log ACL cannot be set", errUnsafe, logDirPath)
		}
		return err
	}
	if err := refuseNamed(s.fd.logDir, logDirPath, aclXattrAccess, aclXattrDefault); err != nil {
		return err
	}
	// Type first, as readFileAt does, so a device node is never opened.
	var pre unix.Stat_t
	switch err := unix.Fstatat(s.fd.logDir, logFileName, &pre, unix.AT_SYMLINK_NOFOLLOW); {
	case errors.Is(err, unix.ENOENT):
		return nil // a later error.log inherits the default entry
	case err != nil:
		return openErr(logDirPath+"/"+logFileName, err)
	case pre.Mode&unix.S_IFMT != unix.S_IFREG:
		return fmt.Errorf("%w: %s/%s is not a regular file", errUnsafe, logDirPath, logFileName)
	}
	fd, err := unix.Openat(s.fd.logDir, logFileName, readFlags, 0)
	if err != nil {
		return openErr(logDirPath+"/"+logFileName, err)
	}
	s.fd.logFile = fd
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("warden-admin: stat %s/%s: %w", logDirPath, logFileName, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		return fmt.Errorf("%w: %s/%s is not a regular file with one link", errUnsafe, logDirPath, logFileName)
	}
	return refuseNamed(fd, logDirPath+"/"+logFileName, aclXattrAccess)
}

func refuseNamed(fd int, display string, attrs ...string) error {
	for _, a := range attrs {
		b, err := readACL(fd, a)
		if err != nil {
			return err
		}
		if b != nil && namedEntry(b) {
			return fmt.Errorf("%w: %s already has a named or unreadable %s entry; remove it first", errACL, display, a)
		}
	}
	return nil
}

// aclWrite is one xattr set, with the bytes it replaces (nil: none)
// and the file's mode before it: setting an access ACL also sets the
// group mode bits to the mask, so a rollback restores the mode too.
type aclWrite struct {
	fd         int
	attr, path string
	data, prev []byte
	mode       uint32
}

// grantLogACL is R1's grant, the first write of phase B. It writes each
// ACL whole, so the default ACL keeps new files no more readable than the
// umask did (other::---, group no more than the directory's group bits,
// mask::r--), and only adds read for the agent user. If any set fails,
// every ACL already changed is restored and the install fails.
func grantLogACL(e env, s *installState) error {
	writes, err := plannedACLs(s)
	if err != nil {
		return err
	}
	set := e.setxattr
	if set == nil {
		set = unix.Fsetxattr
	}
	for i, w := range writes {
		if err := set(w.fd, w.attr, w.data, 0); err != nil {
			err = fmt.Errorf("%w: set %s on %s: %w", errACL, w.attr, w.path, err)
			if rerr := rollbackACLs(writes[:i]); rerr != nil {
				return fmt.Errorf("%w; rollback failed, restore by hand: %w", err, rerr)
			}
			return err
		}
	}
	return nil
}

// plannedACLs reads the ACLs it replaces, then computes the new ones from
// the current owner, effective group and other permissions.
func plannedACLs(s *installState) ([]aclWrite, error) {
	uid := s.acct.AgentUID
	dir, err := aclTarget(s.fd.logDir, logDirPath)
	if err != nil {
		return nil, err
	}
	prevDefault, err := readACL(s.fd.logDir, aclXattrDefault)
	if err != nil {
		return nil, err
	}
	writes := []aclWrite{
		{fd: s.fd.logDir, attr: aclXattrAccess, path: logDirPath, mode: dir.mode, prev: dir.prev, data: marshalACL(
			posixACLEntry{aclUserObj, dir.owner, aclNoID}, posixACLEntry{aclUser, aclPermRX, uid},
			posixACLEntry{aclGroupObj, dir.group, aclNoID}, posixACLEntry{aclMask, dir.group | aclPermRX, aclNoID},
			posixACLEntry{aclOther, dir.other, aclNoID})},
		{fd: s.fd.logDir, attr: aclXattrDefault, path: logDirPath, prev: prevDefault, data: marshalACL(
			posixACLEntry{aclUserObj, dir.owner, aclNoID}, posixACLEntry{aclUser, aclPermR, uid},
			posixACLEntry{aclGroupObj, dir.group & aclPermR, aclNoID}, posixACLEntry{aclMask, aclPermR, aclNoID},
			posixACLEntry{aclOther, 0, aclNoID})},
	}
	if s.fd.logFile >= 0 {
		path := logDirPath + "/" + logFileName
		f, err := aclTarget(s.fd.logFile, path)
		if err != nil {
			return nil, err
		}
		writes = append(writes, aclWrite{fd: s.fd.logFile, attr: aclXattrAccess, path: path, mode: f.mode, prev: f.prev, data: marshalACL(
			posixACLEntry{aclUserObj, f.owner, aclNoID}, posixACLEntry{aclUser, aclPermR, uid},
			posixACLEntry{aclGroupObj, f.group, aclNoID}, posixACLEntry{aclMask, f.group | aclPermR, aclNoID},
			posixACLEntry{aclOther, f.other, aclNoID})})
	}
	return writes, nil
}

// target is one file's current access ACL and permissions.
type target struct {
	prev                []byte
	mode                uint32
	owner, group, other uint16
}

func aclTarget(fd int, path string) (target, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return target{}, fmt.Errorf("%w: stat %s: %w", errACL, path, err)
	}
	prev, err := readACL(fd, aclXattrAccess)
	if err != nil {
		return target{}, err
	}
	o, g, x := perms(st.Mode)
	return target{prev: prev, mode: st.Mode & 0o7777, owner: o, group: effectiveGroup(prev, g), other: x}, nil
}

// effectiveGroup is the group's real permission: with an existing access
// ACL that has a mask, the mode's group bits are the mask, and the group
// gets group:: AND mask::. Copying the mode bits would widen it.
// The kernel validated the ACL when it was stored (one entry per base
// tag, known tags only), so the last GROUP_OBJ and MASK seen are the only
// ones.
func effectiveGroup(acl []byte, modeGroup uint16) uint16 {
	if acl == nil || namedEntry(acl) {
		return modeGroup
	}
	g, m, haveMask := modeGroup, uint16(7), false
	for i := 4; i < len(acl); i += 8 {
		switch binary.LittleEndian.Uint16(acl[i:]) {
		case aclGroupObj:
			g = binary.LittleEndian.Uint16(acl[i+2:]) & 7
		case aclMask:
			m, haveMask = binary.LittleEndian.Uint16(acl[i+2:])&7, true
		}
	}
	if !haveMask {
		return g
	}
	return g & m
}

func perms(mode uint32) (owner, group, other uint16) {
	// #nosec G115 -- each value is masked to 3 bits
	return uint16(mode >> 6 & 7), uint16(mode >> 3 & 7), uint16(mode & 7)
}

// rollbackACLs restores, newest first, each ACL already set.
func rollbackACLs(done []aclWrite) error {
	var errs []error
	for i := len(done) - 1; i >= 0; i-- {
		w := done[i]
		var err error
		if w.prev == nil {
			err = unix.Fremovexattr(w.fd, w.attr)
			if err == nil && w.attr == aclXattrAccess {
				err = unix.Fchmod(w.fd, w.mode)
			}
		} else {
			err = unix.Fsetxattr(w.fd, w.attr, w.prev, 0)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s on %s: %w", w.attr, w.path, err))
		}
	}
	return errors.Join(errs...)
}
