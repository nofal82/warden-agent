package executor

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// FuzzParseConfig checks that ParseConfig never panics, never accepts a
// value outside 1 … 4294967294, and that every accepted input is exactly the
// canonical serialisation of the parsed Config (so no alternative spelling of
// a value can be accepted).
func FuzzParseConfig(f *testing.F) {
	const ok = "agent_uid=1000\nsocket_gid=1000\n"
	seeds := []string{
		ok,
		"agent_uid=1\nsocket_gid=1\n",
		"agent_uid=4294967294\nsocket_gid=4294967294\n",
		"agent_uid=0\nsocket_gid=1\n",
		"agent_uid=4294967295\nsocket_gid=1\n",
		"agent_uid=4294967296\nsocket_gid=1\n",
		"agent_uid=9999999999\nsocket_gid=1\n",
		"agent_uid=01\nsocket_gid=1\n",
		"agent_uid=+1\nsocket_gid=1\n",
		"agent_uid=-1\nsocket_gid=1\n",
		"agent_uid= 1\nsocket_gid=1\n",
		"agent_uid=1 \nsocket_gid=1\n",
		"agent_uid=\t1\nsocket_gid=1\n",
		"agent_uid=\u0661\nsocket_gid=1\n",
		"\xef\xbb\xbf" + ok,
		"agent_uid=1000\r\nsocket_gid=1000\r\n",
		"socket_gid=1000\nagent_uid=1000\n",
		"agent_uid=1000\nagent_uid=1000\n",
		ok + "helper_uid=1\n",
		"agent_uid=1000\nsocket_gid=1000",
		ok + strings.Repeat("x", 257-len(ok)),
		"",
		"\x00",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		c, err := ParseConfig(in)
		if err != nil {
			if c != (Config{}) {
				t.Fatalf("non-zero Config %+v with error", c)
			}
			return
		}
		if len(in) > 256 {
			t.Fatalf("accepted %d bytes", len(in))
		}
		for _, v := range []uint32{c.AgentUID, c.SocketGID} {
			if v < 1 || v > 4294967294 {
				t.Fatalf("accepted out-of-range value %d", v)
			}
		}
		canon := fmt.Sprintf("agent_uid=%d\nsocket_gid=%d\n", c.AgentUID, c.SocketGID)
		if !bytes.Equal(in, []byte(canon)) {
			t.Fatalf("accepted %q which is not the canonical %q", in, canon)
		}
	})
}
