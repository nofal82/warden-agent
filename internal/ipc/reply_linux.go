package ipc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"google.golang.org/protobuf/encoding/protowire"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/envelope/wirescan"
)

const (
	headerLen       = 8
	maxRefusalBytes = 16
)

var errReply = errors.New("reply breaks §4.1 or §4.5")

// frame builds the request frame of §4.1.
func frame(t Type, payload []byte) []byte {
	out := make([]byte, headerLen, headerLen+len(payload))
	out[0] = 1
	out[1] = byte(t)
	binary.BigEndian.PutUint32(out[4:], uint32(len(payload))) //nolint:gosec // len checked ≤ MaxManifestBytes by the caller
	return append(out, payload...)
}

// checkHeader applies the reply rules of §4.1 before any payload byte is
// read (R15) and returns the reply type and length.
func checkHeader(h [headerLen]byte, t Type) (byte, uint32, error) {
	rt, n := h[1], binary.BigEndian.Uint32(h[4:])
	switch {
	case h[0] != 1 || h[2] != 0 || h[3] != 0:
		return 0, 0, fmt.Errorf("%w: version or reserved bytes", errReply)
	case rt != byte(t)|0x80 && rt != ReplyRefusal:
		return 0, 0, fmt.Errorf("%w: reply type %#x for request %#x", errReply, rt, byte(t))
	case n > MaxReplyBytes:
		return 0, 0, fmt.Errorf("%w: length %d over MAX_REPLY_BYTES", errReply, n)
	case rt == ReplyRefusal && n > maxRefusalBytes:
		return 0, 0, fmt.Errorf("%w: refusal of %d bytes", errReply, n)
	}
	return rt, n, nil
}

// decodeReply applies the shared strict decoder (action-envelope R13) and
// the field rules of §4.3 and §4.5 to one payload. The byte slices in the
// result are taken from b itself, never re-encoded (R38).
func (c *Client) decodeReply(t Type, rt byte, b []byte) (Reply, error) {
	if rt == ReplyRefusal {
		var m wardenv1.IpcRefusal
		if wirescan.Unmarshal(b, &m) != nil || agentapiv1.CheckDeclared(&m) != nil {
			return Reply{}, fmt.Errorf("%w: refusal", errReply)
		}
		return Reply{Type: rt, Refusal: m.GetCode()}, nil
	}
	r := Reply{Type: rt}
	switch t {
	case TypeExecute:
		var m wardenv1.ExecuteReply
		if wirescan.Unmarshal(b, &m) != nil || m.GetSignedResult() == nil {
			return Reply{}, fmt.Errorf("%w: ExecuteReply", errReply)
		}
		if err := c.checkSigned(m.GetSignedResult(), MaxResultBodyBytes); err != nil {
			return Reply{}, err
		}
		r.Signed, r.PrimitiveResult = field(b, 1), field(b, 2)
	case TypeStatus, TypeInstallManifest:
		signed, unsigned, err := decodeEither(t, b)
		if err != nil {
			return Reply{}, err
		}
		limit := MaxReplyBytes
		if t == TypeStatus {
			limit = MaxStatusBodyBytes
		}
		if signed != nil {
			if err := c.checkSigned(signed, limit); err != nil {
				return Reply{}, err
			}
			r.Signed = field(b, 1)
		} else {
			if len(unsigned) > limit {
				return Reply{}, fmt.Errorf("%w: unsigned body of %d bytes", errReply, len(unsigned))
			}
			r.UnsignedBody = field(b, 2)
		}
	default:
		return Reply{}, fmt.Errorf("%w: request type %#x", errReply, byte(t))
	}
	return r, nil
}

// decodeEither decodes a StatusReply or TrustInstallReply, of which
// exactly one field is present (§4.5).
func decodeEither(t Type, b []byte) (*wardenv1.SignedDocument, []byte, error) {
	var signed *wardenv1.SignedDocument
	var unsigned []byte
	if t == TypeStatus {
		var m wardenv1.StatusReply
		if wirescan.Unmarshal(b, &m) != nil {
			return nil, nil, fmt.Errorf("%w: StatusReply", errReply)
		}
		signed, unsigned = m.GetSigned(), m.GetUnsignedBody()
	} else {
		var m wardenv1.TrustInstallReply
		if wirescan.Unmarshal(b, &m) != nil {
			return nil, nil, fmt.Errorf("%w: TrustInstallReply", errReply)
		}
		signed, unsigned = m.GetSigned(), m.GetUnsignedBody()
	}
	if (signed != nil) == (len(unsigned) > 0) {
		return nil, nil, fmt.Errorf("%w: not exactly one of signed and unsigned_body", errReply)
	}
	return signed, unsigned, nil
}

// checkSigned applies §4.4 to a container and the R5a key comparison. The
// signature is not verified here: the control plane does that (R40).
func (c *Client) checkSigned(d *wardenv1.SignedDocument, maxBody int) error {
	switch {
	case len(d.GetKeyId()) != KeyIDBytes, len(d.GetSignature()) != SignatureBytes:
		return fmt.Errorf("%w: key_id or signature size", errReply)
	case len(d.GetBody()) == 0 || len(d.GetBody()) > maxBody:
		return fmt.Errorf("%w: body of %d bytes", errReply, len(d.GetBody()))
	case c.keyID != nil && !bytes.Equal(d.GetKeyId(), c.keyID):
		return fmt.Errorf("%w: signed by a key other than the bound one (R5a)", errReply)
	}
	return nil
}

// field returns the value bytes of top-level field num of b, a message the
// strict decoder accepted (so the field occurs at most once), or nil.
func field(b []byte, num protowire.Number) []byte {
	for len(b) > 0 {
		n, typ, k := protowire.ConsumeTag(b)
		if k < 0 {
			return nil
		}
		b = b[k:]
		m := protowire.ConsumeFieldValue(n, typ, b)
		if m < 0 {
			return nil
		}
		if n == num && typ == protowire.BytesType {
			v, _ := protowire.ConsumeBytes(b)
			return v
		}
		b = b[m:]
	}
	return nil
}
