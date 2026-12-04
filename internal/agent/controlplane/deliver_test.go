package controlplane_test

// agent-api R21, R27 (issue #63): a DeliveryAck is sent only after
// StreamConfig.Deliver accepted the delivery; a refusal sends none and
// ends the stream; nil Deliver keeps the M1 behaviour (no ack). Written
// before the implementation.

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
)

func TestConnectDeliveryAck(t *testing.T) {
	t.Parallel()
	const id = 5
	ch := bytes.Repeat([]byte{0xc4}, 32)
	errFull := errors.New("FAKE queue full")
	cases := []struct {
		name    string
		deliver func(*agentapiv1.DeliveryContent) error
		ack     bool
		ends    bool
	}{
		{"accepted", func(*agentapiv1.DeliveryContent) error { return nil }, true, false},
		{"refused", func(*agentapiv1.DeliveryContent) error { return errFull }, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := newStreamPKI(t)
			var mu sync.Mutex
			var acks []uint64
			var ended bool
			srv := startStream(t, p, func(s *session) error {
				if _, err := s.next(5 * time.Second); err != nil {
					return err
				}
				if err := s.send(goodWelcome(t)); err != nil {
					return err
				}
				if err := s.send(statusDelivery(t, id, ch)); err != nil {
					return err
				}
				deadline := time.After(time.Second)
				for {
					select {
					case b, ok := <-s.in:
						if !ok {
							mu.Lock()
							ended = true // the agent closed its side
							mu.Unlock()
							return nil
						}
						if a := decodeAgent(b).GetDeliveryAck(); a != nil {
							mu.Lock()
							acks = append(acks, a.GetDeliveryId())
							mu.Unlock()
						}
					case <-deadline:
						return nil
					}
				}
			})
			cfg := streamCfg(p, newFakeOutbox(t, 0))
			var got []*agentapiv1.DeliveryContent
			if tc.deliver != nil {
				cfg.Deliver = func(c *agentapiv1.DeliveryContent) error {
					mu.Lock()
					got = append(got, c)
					mu.Unlock()
					return tc.deliver(c)
				}
			}
			c := newConnect(t, cfg, srv, nil)
			_, err := c.RunOnce(shortCtx(t, 3*time.Second))
			if tc.ends {
				if err == nil {
					t.Fatal("RunOnce = nil; want the agent to end the stream (R21, R27)")
				}
				waitFor(t, "the server to see the stream end", func() bool { mu.Lock(); defer mu.Unlock(); return ended })
			}
			mu.Lock()
			defer mu.Unlock()
			if tc.deliver != nil && (len(got) != 1 || !bytes.Equal(got[0].GetStatusRequest().GetChallenge(), ch)) {
				t.Fatalf("Deliver called with %v, want the one status request", got)
			}
			if tc.ack != (len(acks) == 1 && acks[0] == id) || (!tc.ack && len(acks) != 0) {
				t.Fatalf("DeliveryAcks %v, want ack=%v for delivery %d", acks, tc.ack, id)
			}
		})
	}
}
