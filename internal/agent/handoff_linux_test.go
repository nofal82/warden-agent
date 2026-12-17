package agent_test

// Attack and failure tests for the bundle-manifest handoff at agent start
// (issue #109): signing-and-updates R33 and AC11, agent-packaging R22,
// agent-identity §5.1 step 3. The agent hands
// /etc/warden-agent/bundle-manifest to the executor once, only while the
// executor's STATUS reports the manifest as NONE_ACCEPTED, never after one
// has been accepted, and never logs the document. Written before the
// implementation.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"
	"testing"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/agent"
	"github.com/nofal82/warden-agent/internal/identity"
	"github.com/nofal82/warden-agent/internal/ipc"
)

const (
	bundleManifestPath = "/etc/warden-agent/bundle-manifest"
	manifestCanary     = "WARDEN-MANIFEST-CANARY-109"
)

// manifestDoc is a fake SignedDocument-shaped byte string carrying the
// canary; the agent never decodes it before handing it over.
func manifestDoc() []byte {
	return append(append([]byte{0x0a, 0x20}, bytes.Repeat([]byte{0x4d}, 32)...), []byte(manifestCanary+"-body")...)
}

func installedEntry(kind wardenv1.TrustKind, state wardenv1.SequenceState) *wardenv1.InstalledDocument {
	d := &wardenv1.InstalledDocument{Kind: kind, SequenceState: state, HashState: wardenv1.HashState_HASH_STATE_UNKNOWN}
	if state == wardenv1.SequenceState_SEQUENCE_STATE_RECORDED {
		d.Sequence, d.HashState, d.Hash, d.InstalledMatches = 3, wardenv1.HashState_HASH_STATE_KNOWN, bytes.Repeat([]byte{0x3c}, 32), true
	}
	return d
}

func manifestState(state wardenv1.SequenceState) func(*wardenv1.ExecutorStatusBody) {
	return func(s *wardenv1.ExecutorStatusBody) {
		s.Installed = []*wardenv1.InstalledDocument{
			installedEntry(wardenv1.TrustKind_TRUST_KIND_KEYSET, wardenv1.SequenceState_SEQUENCE_STATE_RECORDED),
			installedEntry(wardenv1.TrustKind_TRUST_KIND_CATALOG, wardenv1.SequenceState_SEQUENCE_STATE_RECORDED),
		}
		if state != wardenv1.SequenceState_SEQUENCE_STATE_UNSPECIFIED {
			s.Installed = append(s.Installed, installedEntry(wardenv1.TrustKind_TRUST_KIND_MANIFEST, state))
		}
	}
}

func statusReplySigned(t testing.TB, state wardenv1.SequenceState) ipc.Reply {
	t.Helper()
	return ipc.Reply{Type: byte(ipc.TypeStatus) | 0x80, Signed: container(t, statusBytes(t, bootID(0x16), 5, manifestState(state)))}
}

func statusReplyUnsigned(t testing.TB, state wardenv1.SequenceState) ipc.Reply {
	t.Helper()
	return ipc.Reply{Type: byte(ipc.TypeStatus) | 0x80, UnsignedBody: statusBytes(t, bootID(0x16), 5, manifestState(state))}
}

func installedReply(t testing.TB) ipc.Reply {
	t.Helper()
	return ipc.Reply{Type: byte(ipc.TypeInstallManifest) | 0x80, Signed: container(t, trustBytes(t, bootID(0x16), 6))}
}

// fakeInstaller records every InstallManifest call.
type fakeInstaller struct {
	calls [][]byte
	reply ipc.Reply
	err   error
}

func (f *fakeInstaller) InstallManifest(_ context.Context, doc []byte) (ipc.Reply, error) {
	f.calls = append(f.calls, append([]byte(nil), doc...))
	return f.reply, f.err
}

var _ agent.ManifestInstaller = (*fakeInstaller)(nil)

// fakeRead records the path and limit asked for.
type fakeRead struct {
	paths []string
	limit []int64
	data  []byte
	err   error
}

func (r *fakeRead) read(p string, maxBytes int64) ([]byte, error) {
	r.paths = append(r.paths, p)
	r.limit = append(r.limit, maxBytes)
	if r.err != nil {
		return nil, r.err
	}
	return append([]byte(nil), r.data...), nil
}

func captureLog() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), &buf
}

// assertNoDocInLog: the manifest bytes never reach the log, in any
// encoding the logger might pick.
func assertNoDocInLog(t *testing.T, logged string, doc []byte) {
	t.Helper()
	for _, s := range []string{manifestCanary, hex.EncodeToString(doc), base64.StdEncoding.EncodeToString(doc), fmt.Sprintf("%v", doc)} {
		if strings.Contains(logged, s) {
			t.Fatalf("log contains the manifest document (%.40q):\n%s", s, logged)
		}
	}
}

// TestHandBundleManifest: R33, AC11. Exactly one call with the bytes read,
// only while NONE_ACCEPTED; every failure is a WARN and false, without a
// retry here (the ipc client applies R47).
func TestHandBundleManifest(t *testing.T) {
	t.Parallel()
	none := wardenv1.SequenceState_SEQUENCE_STATE_NONE_ACCEPTED
	recorded := wardenv1.SequenceState_SEQUENCE_STATE_RECORDED
	const (
		mustWarn    = 1
		mustNotWarn = -1
	)
	cases := []struct {
		name      string
		start     func(testing.TB) ipc.Reply
		readData  []byte
		readErr   error
		reply     func(testing.TB) ipc.Reply
		installEr error
		cancelled bool
		wantRead  bool
		wantCalls int
		want      bool
		warn      int
	}{
		{name: "none accepted, signed status: one call", start: func(t testing.TB) ipc.Reply { return statusReplySigned(t, none) },
			wantRead: true, wantCalls: 1, want: true, warn: mustNotWarn},
		{name: "none accepted, unsigned status body: one call", start: func(t testing.TB) ipc.Reply { return statusReplyUnsigned(t, none) },
			wantRead: true, wantCalls: 1, want: true, warn: mustNotWarn},
		{name: "manifest RECORDED: no read, no call", start: func(t testing.TB) ipc.Reply { return statusReplySigned(t, recorded) },
			warn: mustNotWarn},
		{name: "no MANIFEST entry: no read, no call", start: func(t testing.TB) ipc.Reply {
			return statusReplySigned(t, wardenv1.SequenceState_SEQUENCE_STATE_UNSPECIFIED)
		}},
		{name: "start reply is a refusal", start: func(testing.TB) ipc.Reply {
			return refusal(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_SHUTTING_DOWN)
		}},
		{name: "start reply container undecodable", start: func(testing.TB) ipc.Reply {
			return ipc.Reply{Type: byte(ipc.TypeStatus) | 0x80, Signed: []byte{0x0a, 0x05, 0x01}}
		}},
		{name: "start reply body undecodable (NONE_ACCEPTED, boot_id absent)", start: func(t testing.TB) ipc.Reply {
			return ipc.Reply{Type: byte(ipc.TypeStatus) | 0x80, Signed: container(t, statusBytes(t, nil, 5, manifestState(none)))}
		}},
		{name: "bundle-manifest missing", start: func(t testing.TB) ipc.Reply { return statusReplySigned(t, none) },
			readErr: fmt.Errorf("open: %w", fs.ErrNotExist), wantRead: true, warn: mustWarn},
		{name: "bundle-manifest unsafe (symlink, wrong owner)", start: func(t testing.TB) ipc.Reply { return statusReplySigned(t, none) },
			readErr: fmt.Errorf("read: %w", identity.ErrUnsafeFile), wantRead: true, warn: mustWarn},
		{name: "bundle-manifest over 32768 bytes", start: func(t testing.TB) ipc.Reply { return statusReplySigned(t, none) },
			readErr: fmt.Errorf("read: %w", identity.ErrFileTooLarge), wantRead: true, warn: mustWarn},
		{name: "bundle-manifest empty", start: func(t testing.TB) ipc.Reply { return statusReplySigned(t, none) },
			readData: []byte{}, wantRead: true, warn: mustWarn},
		{name: "InstallManifest error: one call, no retry", start: func(t testing.TB) ipc.Reply { return statusReplySigned(t, none) },
			installEr: errors.New("ipc: no reply"), wantRead: true, wantCalls: 1, warn: mustWarn},
		{name: "InstallManifest refusal: one call, no retry", start: func(t testing.TB) ipc.Reply { return statusReplySigned(t, none) },
			reply: func(testing.TB) ipc.Reply {
				return refusal(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_BUSY)
			}, wantRead: true, wantCalls: 1, warn: mustWarn},
		{name: "context already cancelled: nothing sent", start: func(t testing.TB) ipc.Reply { return statusReplySigned(t, none) },
			cancelled: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := manifestDoc()
			rd := &fakeRead{data: doc, err: tc.readErr}
			if tc.readData != nil {
				rd.data = tc.readData
			}
			ex := &fakeInstaller{reply: installedReply(t), err: tc.installEr}
			if tc.reply != nil {
				ex.reply = tc.reply(t)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancelled {
				cancel()
			}
			log, buf := captureLog()
			got := agent.HandBundleManifest(ctx, tc.start(t), ex, rd.read, log)

			if got != tc.want {
				t.Errorf("HandBundleManifest = %v, want %v", got, tc.want)
			}
			if len(ex.calls) != tc.wantCalls {
				t.Fatalf("InstallManifest called %d times, want %d", len(ex.calls), tc.wantCalls)
			}
			if tc.wantCalls == 1 && !bytes.Equal(ex.calls[0], doc) {
				t.Fatal("InstallManifest got bytes that differ from the file read")
			}
			if tc.wantRead {
				if len(rd.paths) != 1 || rd.paths[0] != bundleManifestPath || rd.limit[0] != ipc.MaxManifestBytes {
					t.Fatalf("read(%q, %v), want exactly one read(%q, %d)", rd.paths, rd.limit, bundleManifestPath, ipc.MaxManifestBytes)
				}
			} else if !tc.cancelled && len(rd.paths) != 0 {
				t.Fatalf("read %q although the manifest is not NONE_ACCEPTED", rd.paths)
			}
			logged := buf.String()
			hasWarn := strings.Contains(logged, "level=WARN")
			if tc.warn == mustWarn && !hasWarn {
				t.Errorf("no WARN logged:\n%s", logged)
			}
			if tc.warn == mustNotWarn && hasWarn {
				t.Errorf("unexpected WARN:\n%s", logged)
			}
			assertNoDocInLog(t, logged, doc)
		})
	}
}

// TestHandBundleManifestNeverAfter: R33 "MUST NOT hand it again after any
// manifest has been accepted". The next start sees RECORDED and sends
// nothing, even though the file is still there.
func TestHandBundleManifestNeverAfter(t *testing.T) {
	t.Parallel()
	doc := manifestDoc()
	rd := &fakeRead{data: doc}
	ex := &fakeInstaller{reply: installedReply(t)}
	log, buf := captureLog()
	if !agent.HandBundleManifest(context.Background(), statusReplySigned(t, wardenv1.SequenceState_SEQUENCE_STATE_NONE_ACCEPTED), ex, rd.read, log) {
		t.Fatal("first handoff while NONE_ACCEPTED returned false")
	}
	for i := 0; i < 3; i++ {
		if agent.HandBundleManifest(context.Background(), statusReplySigned(t, wardenv1.SequenceState_SEQUENCE_STATE_RECORDED), ex, rd.read, log) {
			t.Fatalf("restart %d: handoff reported true while RECORDED", i+1)
		}
	}
	if len(ex.calls) != 1 || len(rd.paths) != 1 {
		t.Fatalf("calls = %d, reads = %d; want 1 and 1", len(ex.calls), len(rd.paths))
	}
	assertNoDocInLog(t, buf.String(), doc)
}

// TestStartAndHandWiring: the wiring of executorHealth (security and spec
// review). Only the reply to the STATUS at start can trigger the handoff:
// a later reply (the monitor's Run) never does, and a failed start STATUS
// means nothing is read or sent.
func TestStartAndHandWiring(t *testing.T) {
	t.Parallel()
	none := wardenv1.SequenceState_SEQUENCE_STATE_NONE_ACCEPTED
	recorded := wardenv1.SequenceState_SEQUENCE_STATE_RECORDED
	cases := []struct {
		name      string
		replies   []wardenv1.SequenceState // delivered by Start, in order
		ok        bool
		wantCalls int
	}{
		{"start reply NONE_ACCEPTED: one handoff", []wardenv1.SequenceState{none}, true, 1},
		{"start STATUS failed: nothing read or sent", []wardenv1.SequenceState{none}, false, 0},
		{"start returned true with no reply: nothing", nil, true, 0},
		{"only the first reply counts", []wardenv1.SequenceState{recorded, none}, true, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ex := &fakeInstaller{reply: installedReply(t)}
			rd := &fakeRead{data: manifestDoc()}
			log, _ := captureLog()
			later := agent.StartAndHand(context.Background(), func(_ context.Context, on func(ipc.Reply)) bool {
				for _, st := range c.replies {
					on(statusReplySigned(t, st))
				}
				return c.ok
			}, ex, rd.read, log)
			// A later STATUS reply (Run) with NONE_ACCEPTED hands nothing.
			later(statusReplySigned(t, none))
			if len(ex.calls) != c.wantCalls {
				t.Fatalf("InstallManifest calls = %d, want %d", len(ex.calls), c.wantCalls)
			}
			if c.wantCalls == 0 && len(rd.paths) != 0 {
				t.Fatalf("bundle manifest read without a handoff: %v", rd.paths)
			}
		})
	}
}
