//go:build wardentest

package executor

import (
	"bytes"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nofal82/warden-agent/internal/executor/rootfile"
)

func TestParseConfigValid(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want Config
	}{
		{"minimum", "agent_uid=1\nsocket_gid=1\n", Config{AgentUID: 1, SocketGID: 1}},
		{"maximum", "agent_uid=4294967294\nsocket_gid=4294967294\n", Config{AgentUID: 4294967294, SocketGID: 4294967294}},
		{"typical", "agent_uid=998\nsocket_gid=997\n", Config{AgentUID: 998, SocketGID: 997}},
		{"ten digits", "agent_uid=1000000000\nsocket_gid=2147483648\n", Config{AgentUID: 1000000000, SocketGID: 2147483648}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseConfig([]byte(tc.in))
			if err != nil {
				t.Fatalf("ParseConfig(%q): %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestParseConfigInvalid(t *testing.T) {
	const ok = "agent_uid=1000\nsocket_gid=1000\n"
	cases := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"only newline", "\n"},
		{"uid 0 (root)", "agent_uid=0\nsocket_gid=1\n"},
		{"gid 0 (root)", "agent_uid=1\nsocket_gid=0\n"},
		{"uid 4294967295 (-1)", "agent_uid=4294967295\nsocket_gid=1\n"},
		{"gid 4294967295 (-1)", "agent_uid=1\nsocket_gid=4294967295\n"},
		{"uid 9999999999 overflow", "agent_uid=9999999999\nsocket_gid=1\n"},
		{"gid 4294967296 wraps to 0", "agent_uid=1\nsocket_gid=4294967296\n"},
		{"uid 4294967297 wraps to 1", "agent_uid=4294967297\nsocket_gid=1\n"},
		{"uid 11 digits", "agent_uid=10000000000\nsocket_gid=1\n"},
		{"uid 20 digits", "agent_uid=18446744073709551617\nsocket_gid=1\n"},
		{"leading zero", "agent_uid=01\nsocket_gid=1\n"},
		{"leading zero gid", "agent_uid=1\nsocket_gid=0997\n"},
		{"all zeros", "agent_uid=00\nsocket_gid=1\n"},
		{"plus sign", "agent_uid=+1\nsocket_gid=1\n"},
		{"minus sign", "agent_uid=-1\nsocket_gid=1\n"},
		{"leading space value", "agent_uid= 1\nsocket_gid=1\n"},
		{"trailing space value", "agent_uid=1 \nsocket_gid=1\n"},
		{"space before equals", "agent_uid =1\nsocket_gid=1\n"},
		{"leading space line", " agent_uid=1\nsocket_gid=1\n"},
		{"tab value", "agent_uid=\t1\nsocket_gid=1\n"},
		{"trailing tab", "agent_uid=1\t\nsocket_gid=1\n"},
		{"arabic-indic digit", "agent_uid=\u0661\nsocket_gid=1\n"},
		{"fullwidth digit", "agent_uid=\uff11\nsocket_gid=1\n"},
		{"superscript digit", "agent_uid=\u00b9\nsocket_gid=1\n"},
		{"devanagari digit", "agent_uid=1\nsocket_gid=\u0967\n"},
		{"hex value", "agent_uid=0x10\nsocket_gid=1\n"},
		{"exponent", "agent_uid=1e3\nsocket_gid=1\n"},
		{"underscore separator", "agent_uid=1_000\nsocket_gid=1\n"},
		{"empty value", "agent_uid=\nsocket_gid=1\n"},
		{"empty gid value", "agent_uid=1\nsocket_gid=\n"},
		{"BOM", "\xef\xbb\xbf" + ok},
		{"CRLF", "agent_uid=1000\r\nsocket_gid=1000\r\n"},
		{"CR only", "agent_uid=1000\rsocket_gid=1000\r"},
		{"CR at end", ok + "\r"},
		{"swapped order", "socket_gid=1000\nagent_uid=1000\n"},
		{"duplicate agent_uid", "agent_uid=1000\nagent_uid=1000\n"},
		{"duplicate whole", ok + ok},
		{"third line helper_uid", ok + "helper_uid=1001\n"},
		{"third line format", ok + "format=1\n"},
		{"format first", "format=1\n" + ok},
		{"missing final newline", "agent_uid=1000\nsocket_gid=1000"},
		{"missing socket_gid", "agent_uid=1000\n"},
		{"missing agent_uid", "socket_gid=1000\n"},
		{"blank line between", "agent_uid=1000\n\nsocket_gid=1000\n"},
		{"blank line at end", ok + "\n"},
		{"blank line at start", "\n" + ok},
		{"comment line", "# warden\n" + ok},
		{"inline comment", "agent_uid=1000 # x\nsocket_gid=1000\n"},
		{"uppercase key", "AGENT_UID=1000\nsocket_gid=1000\n"},
		{"double equals", "agent_uid==1000\nsocket_gid=1000\n"},
		{"colon separator", "agent_uid:1000\nsocket_gid=1000\n"},
		{"quoted value", "agent_uid=\"1000\"\nsocket_gid=1000\n"},
		{"name instead of number", "agent_uid=warden\nsocket_gid=1000\n"},
		{"shell substitution", "agent_uid=$(id -u)\nsocket_gid=1000\n"},
		{"semicolon", "agent_uid=1000;0\nsocket_gid=1000\n"},
		{"NUL in value", "agent_uid=1000\x00\nsocket_gid=1000\n"},
		{"NUL at end", ok + "\x00"},
		{"high byte", "agent_uid=1000\xff\nsocket_gid=1000\n"},
		{"invalid utf8", "\xc3\x28" + ok},
		{"key with unicode lookalike", "agent\u2010uid=1000\nsocket_gid=1000\n"},
		{"257 bytes", ok + strings.Repeat("x", 257-len(ok))},
		{"256 bytes padded", ok + strings.Repeat("#", 256-len(ok))},
		{"10 KB", strings.Repeat("agent_uid=1\n", 1000)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseConfig([]byte(tc.in))
			if err == nil {
				t.Fatalf("ParseConfig(%q) accepted: %+v", tc.in, got)
			}
			if got != (Config{}) {
				t.Fatalf("ParseConfig(%q) returned non-zero Config %+v with error", tc.in, got)
			}
		})
	}
}

func TestParseConfigNil(t *testing.T) {
	if _, err := ParseConfig(nil); err == nil {
		t.Fatal("nil input accepted")
	}
}

func confPolicy(t *testing.T) (rootfile.Policy, string) {
	t.Helper()
	top := t.TempDir()
	if err := chmodDir(top, 0o700); err != nil {
		t.Fatal(err)
	}
	d := filepath.Join(top, "etc")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return rootfile.ForTest(ownUID(), top), filepath.Join(d, "executor.conf")
}

func writeMode(t *testing.T, path string, data []byte, mode fs.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestLoadConfigHappy(t *testing.T) {
	p, path := confPolicy(t)
	writeMode(t, path, []byte("agent_uid=998\nsocket_gid=997\n"), 0o400)
	c, err := LoadConfig(p, path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if c != (Config{AgentUID: 998, SocketGID: 997}) {
		t.Fatalf("got %+v", c)
	}
}

func TestLoadConfigRefusals(t *testing.T) {
	good := []byte("agent_uid=998\nsocket_gid=997\n")
	cases := []struct {
		name  string
		data  []byte
		mode  fs.FileMode
		setup func(t *testing.T, path string)
		// unsafe means the refusal is a file-rule one and must wrap ErrUnsafe.
		unsafe bool
	}{
		{name: "mode 0600", data: good, mode: 0o600, unsafe: true},
		{name: "mode 0440", data: good, mode: 0o440, unsafe: true},
		{name: "mode 0404", data: good, mode: 0o404, unsafe: true},
		{name: "mode 0644", data: good, mode: 0o644, unsafe: true},
		{name: "setuid", data: good, mode: 0o400 | fs.ModeSetuid, unsafe: true},
		{name: "empty file", data: nil, mode: 0o400, unsafe: true},
		{name: "257 bytes", data: bytes.Repeat([]byte{'a'}, 257), mode: 0o400, unsafe: true},
		{name: "1 MB", data: bytes.Repeat([]byte{'a'}, 1<<20), mode: 0o400, unsafe: true},
		{name: "bad content uid 0", data: []byte("agent_uid=0\nsocket_gid=997\n"), mode: 0o400},
		{name: "bad content CRLF", data: []byte("agent_uid=998\r\nsocket_gid=997\r\n"), mode: 0o400},
		{name: "dir 0750", data: good, mode: 0o400, unsafe: true, setup: func(t *testing.T, path string) {
			if err := chmodDir(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "symlink", data: good, mode: 0o400, unsafe: true, setup: func(t *testing.T, path string) {
			real := path + ".real"
			if err := os.Rename(path, real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, path); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "missing", data: good, mode: 0o400, setup: func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, path := confPolicy(t)
			writeMode(t, path, tc.data, tc.mode)
			t.Cleanup(func() { _ = chmodDir(filepath.Dir(path), 0o700) })
			if tc.setup != nil {
				tc.setup(t, path)
			}
			c, err := LoadConfig(p, path)
			if err == nil {
				t.Fatalf("LoadConfig accepted: %+v", c)
			}
			if c != (Config{}) {
				t.Fatalf("non-zero Config with error: %+v", c)
			}
			if tc.unsafe && !errors.Is(err, rootfile.ErrUnsafe) {
				t.Fatalf("file-rule refusal %v does not wrap rootfile.ErrUnsafe", err)
			}
		})
	}
	t.Run("wrong uid", func(t *testing.T) {
		p, path := confPolicy(t)
		writeMode(t, path, good, 0o400)
		p = rootfile.ForTest(p.UID()+1, p.Top())
		if _, err := LoadConfig(p, path); !errors.Is(err, rootfile.ErrUnsafe) {
			t.Fatalf("wrong owner: err %v, want ErrUnsafe", err)
		}
	})
}

// ownUID is the test process uid as uint32, bounds-checked.
func ownUID() uint32 {
	u := os.Getuid()
	if u < 0 || u > math.MaxUint32 {
		panic("uid out of range")
	}
	return uint32(u)
}

// chmodDir sets a test directory's mode; modes come from the test table.
func chmodDir(path string, mode fs.FileMode) error { return os.Chmod(path, mode) }
