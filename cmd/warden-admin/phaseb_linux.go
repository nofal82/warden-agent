package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"

	"golang.org/x/sys/unix"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	store "github.com/nofal82/warden-agent/internal/executorstore"
	"github.com/nofal82/warden-agent/internal/identity"
	"github.com/nofal82/warden-agent/internal/truststate"
)

// File names of §4.3 that no shared package defines.
const (
	fileRootKeyCopy    = "root-key.pub"
	fileBundleManifest = "bundle-manifest"
	fileSeed           = "result-key.seed"
	seedSize           = ed25519.SeedSize
)

const tmpFlags = unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC

// writer performs phase B's writes, each through a directory descriptor
// that was checked when it was opened or created (R23; agent-identity
// R34b). Nothing is ever opened, changed or removed by path.
type writer struct {
	e               env
	root, gid       int // root's uid and gid
	agent, agentGID int // the agent's uid and gid (R1)
}

// phaseB writes §5.1 phase B in order (R23): binaries; executor
// configuration, then the result seed (R24); executor state; agent
// configuration with executor-binding last (R25); agent state; units
// last, so an installer that stops part-way leaves nothing that starts
// (R33). It returns the result-key fingerprint.
func phaseB(e env, s *installState) (string, error) {
	w := writer{e: e, root: e.rootUID, gid: e.rootGID, agent: int(s.acct.AgentUID), agentGID: int(s.acct.AgentGID)}
	// R1's log ACL first: if it cannot be set, it is rolled back and
	// nothing else has been written.
	if err := grantLogACL(e, s); err != nil {
		return "", err
	}
	steps := []func(*installState) (string, error){
		w.binaries, w.executorConf, w.executorState, w.agentConf, w.agentState, w.units,
	}
	var fp string
	for _, step := range steps {
		got, err := step(s)
		if err != nil {
			return "", err
		}
		if got != "" {
			fp = got
		}
	}
	return fp, nil
}

// binaries is step 1 (§4.1). /usr/local/libexec is created when the
// distribution has none (a recorded decision, #108 1b-i).
func (w writer) binaries(s *installState) (string, error) {
	libexec, err := w.openOrMake(s.fd.usrLocal, "libexec", "usr/local/libexec", 0o755)
	if err != nil {
		return "", err
	}
	defer closeFD(libexec)
	dir, err := w.mkdir(libexec, "warden", "usr/local/libexec/warden", w.root, w.gid, 0o755)
	if err != nil {
		return "", err
	}
	defer closeFD(dir)
	bin := func(c string) []byte { return s.files.Binaries[c+"-"+w.e.arch] }
	if err := w.file(dir, "warden-agent", "usr/local/libexec/warden/warden-agent", w.root, w.gid, 0o755, bin("warden-agent")); err != nil {
		return "", err
	}
	if err := w.file(dir, "warden-executor", "usr/local/libexec/warden/warden-executor", w.root, w.gid, 0o755, bin("warden-executor")); err != nil {
		return "", err
	}
	return "", w.file(s.fd.sbin, "warden-admin", "usr/local/sbin/warden-admin", w.root, w.gid, 0o700, bin("warden-admin"))
}

// executorConf is step 2: /etc/warden-executor/ (§4.3, §4.4), the
// result seed last (R24). It returns the result-key fingerprint.
func (w writer) executorConf(s *installState) (string, error) {
	dir, err := w.mkdir(s.fd.etc, "warden-executor", "etc/warden-executor", w.root, w.gid, 0o700)
	if err != nil {
		return "", err
	}
	defer closeFD(dir)
	conf := fmt.Sprintf("agent_uid=%d\nsocket_gid=%d\n", s.acct.AgentUID, s.acct.IPCGID)
	for _, f := range []struct {
		name string
		mode uint32
		data []byte
	}{
		{"executor.conf", 0o400, []byte(conf)},
		{identity.FileServerID, 0o400, []byte(s.b.ServerID)},
		{fileRootKeyCopy, 0o600, s.files.RootKey},
	} {
		if err := w.file(dir, f.name, "etc/warden-executor/"+f.name, w.root, w.gid, f.mode, f.data); err != nil {
			return "", err
		}
	}
	keys, err := w.mkdir(dir, "envelope-keys", "etc/warden-executor/envelope-keys", w.root, w.gid, 0o700)
	if err != nil {
		return "", err
	}
	defer closeFD(keys)
	if err := w.file(keys, "keyset", "etc/warden-executor/envelope-keys/keyset", w.root, w.gid, 0o600, s.files.Keyset); err != nil {
		return "", err
	}
	if err := w.file(dir, "catalog", "etc/warden-executor/catalog", w.root, w.gid, 0o600, s.files.Catalog); err != nil {
		return "", err
	}
	return w.seed(s, dir)
}

// seed is R24 and R25's MAC: 32 bytes from crypto/rand, written root
// 0400; the binding is computed over the key derived from the bytes
// written, and the secret is wiped by BindingMAC.
func (w writer) seed(s *installState, dir int) (string, error) {
	seed := make([]byte, seedSize)
	defer clear(seed)
	if _, err := io.ReadFull(w.e.rand, seed); err != nil {
		return "", fmt.Errorf("%w: result-key seed: %w", errWrite, err)
	}
	if err := w.file(dir, fileSeed, "etc/warden-executor/"+fileSeed, w.root, w.gid, 0o400, seed); err != nil {
		return "", err
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := append([]byte(nil), priv[seedSize:]...)
	clear(priv)
	mac := s.b.BindingMAC(pub)
	s.binding = append(pub, mac[:]...)
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:]), nil
}

// executorState is step 3: the store directories and INITIAL watermark
// (action-envelope §4.4), the installer's trust-state (§4.4a) over the
// exact bytes written in step 2, and the empty lock file.
func (w writer) executorState(s *installState) (string, error) {
	wm, err := store.Encode(&wardenv1.Watermark{FormatVersion: 1, WatermarkState: wardenv1.WatermarkState_WATERMARK_STATE_INITIAL})
	if err != nil {
		return "", fmt.Errorf("%w: %w", errWrite, err)
	}
	ts, err := truststate.MarshalTrustState(installerTrustState(s))
	if err != nil {
		return "", fmt.Errorf("%w: %w", errWrite, err)
	}
	dir, err := w.mkdir(s.fd.varLib, "warden-executor", "var/lib/warden-executor", w.root, w.gid, 0o700)
	if err != nil {
		return "", err
	}
	defer closeFD(dir)
	envs, err := w.mkdir(dir, "envelopes", "var/lib/warden-executor/envelopes", w.root, w.gid, 0o700)
	if err != nil {
		return "", err
	}
	defer closeFD(envs)
	for _, sub := range []string{"by-action", "by-key"} {
		fd, err := w.mkdir(envs, sub, "var/lib/warden-executor/envelopes/"+sub, w.root, w.gid, 0o700)
		if err != nil {
			return "", err
		}
		closeFD(fd)
	}
	if err := w.file(envs, "watermark", "var/lib/warden-executor/envelopes/watermark", w.root, w.gid, 0o600, wm); err != nil {
		return "", err
	}
	if err := w.file(dir, "trust-state", "var/lib/warden-executor/trust-state", w.root, w.gid, 0o600, ts); err != nil {
		return "", err
	}
	return "", w.file(dir, "trust-state.lock", "var/lib/warden-executor/trust-state.lock", w.root, w.gid, 0o600, nil)
}

// installerTrustState is action-envelope §4.4a "The installer's file".
func installerTrustState(s *installState) *wardenv1.TrustStateFile {
	known := func(seq uint64, b []byte) *wardenv1.TrustRecord {
		sum := sha256.Sum256(b)
		return &wardenv1.TrustRecord{SequenceState: wardenv1.SequenceState_SEQUENCE_STATE_RECORDED, Sequence: seq,
			HashState: wardenv1.HashState_HASH_STATE_KNOWN, Hash: sum[:]}
	}
	return &wardenv1.TrustStateFile{
		FormatVersion: 1,
		Keyset:        known(s.trust.Keyset.Sequence(), s.files.Keyset),
		Catalog:       known(s.trust.Catalog.Sequence(), s.files.Catalog),
		Manifest: &wardenv1.TrustRecord{SequenceState: wardenv1.SequenceState_SEQUENCE_STATE_NONE_ACCEPTED,
			HashState: wardenv1.HashState_HASH_STATE_UNKNOWN},
		RecoveryState: wardenv1.RecoveryState_RECOVERY_STATE_NO_RECOVERY,
		FloorState:    wardenv1.FloorState_FLOOR_STATE_NO_FLOOR,
	}
}

// agentConf is step 4: /etc/warden-agent/ (agent-identity §4.7, R10e),
// executor-binding last (R25). The manifest is written unverified (R22);
// a bundle without one writes no file (a recorded decision, #108 1b-i).
func (w writer) agentConf(s *installState) (string, error) {
	endpoints, err := json.Marshal(struct {
		Enroll     string `json:"enroll_endpoint"`
		Agent      string `json:"agent_endpoint"`
		ServerName string `json:"server_name"`
	}{s.b.Endpoints.Enroll, s.b.Endpoints.Agent, s.b.Endpoints.ServerName})
	if err != nil {
		return "", fmt.Errorf("%w: endpoints.json: %w", errWrite, err)
	}
	dir, err := w.mkdir(s.fd.etc, "warden-agent", "etc/warden-agent", w.root, w.gid, 0o755)
	if err != nil {
		return "", err
	}
	defer closeFD(dir)
	files := []struct {
		name string
		data []byte
	}{
		{identity.FileServerID, []byte(s.b.ServerID)},
		{identity.FileControlPlaneCA, s.b.ControlPlaneCA},
		{identity.FileAgentCA, s.b.AgentCA},
		{identity.FileEndpoints, endpoints},
		{fileRootKeyCopy, s.files.RootKey},
	}
	if s.b.Manifest != nil {
		files = append(files, struct {
			name string
			data []byte
		}{fileBundleManifest, s.b.Manifest})
	}
	for _, f := range files {
		if err := w.file(dir, f.name, "etc/warden-agent/"+f.name, w.root, w.gid, 0o644, f.data); err != nil {
			return "", err
		}
	}
	return "", w.file(dir, identity.FileExecutorBinding, "etc/warden-agent/"+identity.FileExecutorBinding, w.root, w.gid, 0o644, s.binding)
}

// agentState is step 5 (R26, R29; agent-identity R34b): identity/ before
// the token, then outbox/queue/. /var/lib/warden-agent is agent-writable,
// so everything goes through the descriptors phase A checked and kept.
func (w writer) agentState(s *installState) (string, error) {
	dir, err := w.mkdir(s.fd.agent, "identity", "var/lib/warden-agent/identity", w.agent, w.agentGID, 0o700)
	if err != nil {
		return "", err
	}
	defer closeFD(dir)
	exp := strconv.FormatInt(s.b.ExpiresAt, 10)
	token := []byte(s.b.Token)
	defer clear(token) // best effort: the string itself cannot be cleared
	for _, f := range []struct {
		name string
		data []byte
	}{{identity.FileToken, token}, {identity.FileTokenExpires, []byte(exp)}} {
		if err := w.file(dir, f.name, "var/lib/warden-agent/identity/"+f.name, w.agent, w.agentGID, 0o600, f.data); err != nil {
			return "", err
		}
	}
	q, err := w.mkdir(s.fd.outbox, "queue", "var/lib/warden-agent/outbox/queue", w.agent, w.agentGID, 0o700)
	closeFD(q)
	return "", err
}

// units is step 6, last (R23).
func (w writer) units(s *installState) (string, error) {
	for _, u := range []struct{ name, text string }{
		{unitNameMount, unitMountText}, {unitNameExecutor, unitExecutorText}, {unitNameAgent, unitAgentText},
	} {
		if err := w.file(s.fd.systemd, u.name, "etc/systemd/system/"+u.name, w.root, w.gid, 0o644, []byte(u.text)); err != nil {
			return "", err
		}
	}
	return "", nil
}

// done reports one durable entry to the test seam.
func (w writer) done(rel string) error {
	if w.e.afterWrite == nil {
		return nil
	}
	if err := w.e.afterWrite(rel); err != nil {
		return fmt.Errorf("%w: after %s: %w", errWrite, rel, err)
	}
	return nil
}

// openOrMake opens name in parent as a root directory, not group- or
// other-writable, creating it with mode when it does not exist.
func (w writer) openOrMake(parent int, name, rel string, mode uint32) (int, error) {
	fd, err := openDir(parent, name, "/"+rel, w.root, noGroupOtherWrite)
	if errors.Is(err, os.ErrNotExist) {
		return w.mkdir(parent, name, rel, w.root, w.gid, mode)
	}
	return fd, err
}

// mkdir creates name in parent (mkdirat: an existing entry of any type,
// a symlink included, refuses), opens it without following a symlink,
// checks that it is still the directory just made (owner root, mode
// 0700, as created), then sets owner and mode on the descriptor and
// makes the entry durable.
func (w writer) mkdir(parent int, name, rel string, uid, gid int, mode uint32) (int, error) {
	if err := unix.Mkdirat(parent, name, 0o700); err != nil {
		return -1, writeErr(rel, err)
	}
	fd, err := unix.Openat(parent, name, dirFlags, 0)
	if err != nil {
		return -1, writeErr(rel, err)
	}
	if err := checkFD(fd, "/"+rel, unix.S_IFDIR, w.root, 0o077); err != nil {
		closeFD(fd)
		return -1, fmt.Errorf("%w: %w", errWrite, err)
	}
	err = unix.Fchown(fd, uid, gid)
	if err == nil {
		err = unix.Fchmod(fd, mode)
	}
	if err == nil {
		err = unix.Fsync(fd)
	}
	if err == nil {
		err = unix.Fsync(parent)
	}
	if err == nil {
		err = w.done(rel)
	}
	if err != nil {
		closeFD(fd)
		return -1, writeErr(rel, err)
	}
	return fd, nil
}

// file is R23 for one file: a random temporary name created with O_EXCL
// and O_NOFOLLOW, owner and mode set on the descriptor, the data written
// and fsynced, then renamed with RENAME_NOREPLACE (an existing entry, a
// symlink included, refuses and is never followed or replaced), then the
// directory fsynced.
func (w writer) file(dfd int, name, rel string, uid, gid int, mode uint32, data []byte) error {
	tmp, err := tempName()
	if err != nil {
		return writeErr(rel, err)
	}
	if err := writeTemp(dfd, tmp, uid, gid, mode, data); err != nil {
		_ = unix.Unlinkat(dfd, tmp, 0)
		return writeErr(rel, err)
	}
	if err := unix.Renameat2(dfd, tmp, dfd, name, unix.RENAME_NOREPLACE); err != nil {
		_ = unix.Unlinkat(dfd, tmp, 0)
		return writeErr(rel, err)
	}
	if err := unix.Fsync(dfd); err != nil {
		return writeErr(rel, err)
	}
	return w.done(rel)
}

func writeTemp(dfd int, name string, uid, gid int, mode uint32, data []byte) error {
	fd, err := unix.Openat(dfd, name, tmpFlags, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	err = unix.Fchown(fd, uid, gid)
	if err == nil {
		err = unix.Fchmod(fd, mode)
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func tempName() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return ".tmp-" + hex.EncodeToString(b[:]), nil
}

// writeErr: an entry that already exists is a previous installation or a
// race (R19); anything else stops phase B (R33).
func writeErr(rel string, err error) error {
	if errors.Is(err, errWrite) {
		return err
	}
	if errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("%w: /%s appeared during install (R19)", errPrevious, rel)
	}
	return fmt.Errorf("%w: /%s: %w", errWrite, rel, err)
}

// removeBundle is R27: unlink the enrollment bundle only if its name
// still refers to the file read in phase A (same device and inode), then
// make the removal durable.
func removeBundle(s *installState) error {
	var st unix.Stat_t
	if err := unix.Fstatat(s.fd.bundleDir, s.bundleName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("%w: enrollment bundle before removal: %w", errWrite, err)
	}
	if st.Dev != s.bundleStat.Dev || st.Ino != s.bundleStat.Ino {
		return fmt.Errorf("%w: the enrollment bundle was replaced during install; it was not removed", errUnsafe)
	}
	if err := unix.Unlinkat(s.fd.bundleDir, s.bundleName, 0); err != nil {
		return fmt.Errorf("%w: remove the enrollment bundle: %w", errWrite, err)
	}
	if err := unix.Fsync(s.fd.bundleDir); err != nil {
		return fmt.Errorf("%w: fsync the enrollment bundle directory: %w", errWrite, err)
	}
	return nil
}
