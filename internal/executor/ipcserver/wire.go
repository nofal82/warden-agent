package ipcserver

import (
	"encoding/binary"

	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

// Peer is who a socket serves (R4).
type Peer uint8

// The two peers.
const (
	PeerAgent Peer = 1
	PeerRoot  Peer = 2
)

// Type is a request type of the M2 closed set (R8 as amended by warden
// #101): 0x03, 0x04, 0x06 and 0x07 stay reserved until M3 and are refused
// FRAME_INVALID like any unknown type.
type Type uint8

// Request types served in M2.
const (
	TypeStatus          Type = 0x01
	TypeExecute         Type = 0x02
	TypeInstallManifest Type = 0x05
)

// ReplyRefusal is the reply type of an unsigned protocol refusal (§4.3).
const ReplyRefusal = 0xFF

// Early names why a request is answered with a signed reply before its
// payload is read (R12).
type Early uint8

// Early reasons.
const (
	EarlyOversized  Early = 1 // EXECUTE over MAX_ENVELOPE_BYTES
	EarlyMalformed  Early = 2 // EXECUTE with length 0
	EarlyDocInvalid Early = 3 // INSTALL_MANIFEST length out of range
)

const (
	headerLen     = 8
	maxReplyBytes = 49_152
	maxEnvelope   = 16_384
)

// rule is one row of §4.2: length bounds and which sockets accept it.
type rule struct {
	min, max    uint32
	agent, root bool
}

var rules = map[Type]rule{
	TypeExecute:         {1, maxEnvelope, true, false},
	TypeInstallManifest: {1, 32_768, true, false},
}

type header struct {
	typ    Type
	length uint32
}

// parseHeader returns false for any FRAME_INVALID header (§4.1, R12).
func parseHeader(b [headerLen]byte) (header, bool) {
	h := header{typ: Type(b[1]), length: binary.BigEndian.Uint32(b[4:])}
	if b[0] != 1 || b[2] != 0 || b[3] != 0 {
		return h, false
	}
	if h.typ == TypeStatus {
		return h, h.length == 0 || h.length == 32
	}
	_, ok := rules[h.typ]
	return h, ok
}

// replyFrame builds a reply; a payload over MAX_REPLY_BYTES is never sent.
func replyFrame(replyType byte, payload []byte) ([]byte, bool) {
	n := len(payload)
	if n > maxReplyBytes {
		return nil, false
	}
	out := make([]byte, headerLen, headerLen+n)
	out[0] = 1
	out[1] = replyType
	binary.BigEndian.PutUint32(out[4:], uint32(n))
	return append(out, payload...), true
}

func refusal(code wardenv1.IpcRefusalCode) ([]byte, bool) {
	b, err := proto.Marshal(&wardenv1.IpcRefusal{Code: code})
	if err != nil {
		return nil, false
	}
	return replyFrame(ReplyRefusal, b)
}
