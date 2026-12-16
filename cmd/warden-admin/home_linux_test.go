package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// The production homeWritable (R1), as the test's own uid: what the
// agent could write or create counts as writable.
func TestHomeWritable(t *testing.T) {
	t.Parallel()
	uid := uint32(os.Getuid()) // #nosec G115 -- a uid fits in uint32
	d := t.TempDir()
	mk := func(rel string, m os.FileMode) string {
		p := filepath.Join(d, rel)
		if err := os.Mkdir(p, m); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ro := mk("ro", 0o555)
	rw := mk("rw", 0o700)
	link := filepath.Join(d, "dangling")
	if err := os.Symlink(filepath.Join(d, "nowhere"), link); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		home string
		want bool
	}{
		{ro, false},
		{rw, true},
		{filepath.Join(ro, "home"), false},       // created nowhere the agent can write
		{filepath.Join(rw, "home"), true},        // the agent could create it
		{filepath.Join(rw, "a", "b", "c"), true}, // nearest existing ancestor decides
		{link, true},                             // dangling symlink
		{"/nonexistent-warden-test-home", false}, // "/" is not writable by this uid
	} {
		got, err := homeWritable(c.home, uid, nil)
		if err != nil || got != c.want {
			t.Errorf("homeWritable(%s) = %v, %v; want %v", c.home, got, err, c.want)
		}
	}
}

// runMain's final exit codes (#108 part 1b-i): 2 usage, 1 a refusal or
// a stop, 0 installed. Refusals run first and change nothing; the valid
// install runs next, and a second install on the installed tree refuses
// (R19; the enrollment bundle is gone).
func TestRunMainExitCodes(t *testing.T) {
	t.Parallel()
	w := newWorld(t).build()
	before := snapshot(t, w.root)
	var out, errOut bytes.Buffer
	run := func(args []string, want int) {
		t.Helper()
		if got := runMain(0, w.env(), args, &out, &errOut); got != want {
			t.Errorf("runMain(%q) = %d, want %d (stderr %q)", args, got, want, errOut.String())
		}
	}
	run(nil, 2)
	run([]string{"uninstall"}, 2)
	run(append([]string{"install"}, append(w.args(), "--extra")...), 1)
	assertUnchanged(t, before, snapshot(t, w.root))
	run(append([]string{"install"}, w.args()...), 0)
	run(append([]string{"install"}, w.args()...), 1)
	w.assertNoSecret(t, out.String()+errOut.String())
}
