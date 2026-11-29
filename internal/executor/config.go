package executor

import (
	"fmt"
	"regexp"
	"strconv"

	"github.com/nofal82/warden-agent/internal/executor/rootfile"
)

// maxConfigBytes is the §4.4 size limit of executor.conf.
const maxConfigBytes = 256

// configRE is the whole file of agent-packaging §4.4: two lines, this
// order, one '\n' each, decimal values without sign or leading zero.
var configRE = regexp.MustCompile(`\Aagent_uid=([1-9][0-9]{0,9})\nsocket_gid=([1-9][0-9]{0,9})\n\z`)

// Config holds the two numbers the executor never resolves by name (R15).
type Config struct {
	AgentUID  uint32
	SocketGID uint32
}

// ParseConfig accepts exactly the §4.4 format and nothing else.
func ParseConfig(b []byte) (Config, error) {
	if len(b) > maxConfigBytes {
		return Config{}, fmt.Errorf("executor.conf has %d bytes, limit %d", len(b), maxConfigBytes)
	}
	m := configRE.FindSubmatch(b)
	if m == nil {
		return Config{}, fmt.Errorf("executor.conf does not match the agent-packaging §4.4 format")
	}
	uid, err := configValue(m[1])
	if err != nil {
		return Config{}, fmt.Errorf("agent_uid: %w", err)
	}
	gid, err := configValue(m[2])
	if err != nil {
		return Config{}, fmt.Errorf("socket_gid: %w", err)
	}
	return Config{AgentUID: uid, SocketGID: gid}, nil
}

// configValue enforces 1 … 4,294,967,294; 4,294,967,295 is (uid_t)-1.
func configValue(b []byte) (uint32, error) {
	v, err := strconv.ParseUint(string(b), 10, 32)
	if err != nil || v == 0 || v > 4_294_967_294 {
		return 0, fmt.Errorf("value %q outside 1 to 4294967294", b)
	}
	return uint32(v), nil
}

// LoadConfig reads executor.conf (root, mode 0400) under the R10 file rules.
func LoadConfig(p rootfile.Policy, path string) (Config, error) {
	b, err := p.ReadFile(path, 0o400, 1, maxConfigBytes)
	if err != nil {
		return Config{}, fmt.Errorf("executor.conf: %w", err)
	}
	return ParseConfig(b)
}
