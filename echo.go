package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/pion/stun/v3"
)

const messageHeader = 21

type requestID struct {
	cycle uint32
	seq   uint32
	token [8]byte
}

func makePayload(cycle, seq, size int) ([]byte, requestID, error) {
	data := make([]byte, size)
	copy(data, "RLB1")
	data[4] = 1
	binary.BigEndian.PutUint32(data[5:9], uint32(cycle))
	binary.BigEndian.PutUint32(data[9:13], uint32(seq))
	if _, err := rand.Read(data[13:]); err != nil {
		return nil, requestID{}, err
	}
	id, _ := payloadID(data)
	return data, id, nil
}

func payloadID(data []byte) (requestID, bool) {
	if len(data) < messageHeader || len(data) > 512 || string(data[:4]) != "RLB1" || data[4] != 1 {
		return requestID{}, false
	}
	var id requestID
	id.cycle = binary.BigEndian.Uint32(data[5:9])
	id.seq = binary.BigEndian.Uint32(data[9:13])
	copy(id.token[:], data[13:21])
	return id, true
}

func expectedPeer(m *stun.Message, expected netip.AddrPort) (netip.AddrPort, bool) {
	if m.Type != stun.NewType(stun.MethodData, stun.ClassIndication) {
		return netip.AddrPort{}, false
	}
	peer, err := address(m, stun.AttrXORPeerAddress)
	return peer, err == nil && peer == expected
}

func classify(data, wanted []byte, id requestID, seen map[requestID]bool) string {
	got, ok := payloadID(data)
	switch {
	case !ok:
		return "invalid"
	case seen[got]:
		return "duplicate"
	case got != id:
		return "foreign_id"
	case wanted != nil && !bytes.Equal(data, wanted):
		return "mismatch"
	default:
		return "match"
	}
}

func (c *client) receiveData(ctx context.Context, until time.Time, peer *client, id requestID, seen map[requestID]bool) ([]byte, error) {
	for {
		m, err := c.receive(ctx, until)
		if err != nil {
			return nil, err
		}
		if _, ok := expectedPeer(m, peer.relay); !ok {
			c.log.Invalid++
			continue
		}
		data, err := m.Get(stun.AttrData)
		if err != nil {
			c.log.Invalid++
			continue
		}
		switch classify(data, nil, id, seen) {
		case "match":
			seen[id] = true
			return data, nil
		case "duplicate":
			c.log.EchoDuplicate++
		default:
			c.log.Invalid++
		}
	}
}

func echo(ctx context.Context, cycle, seq, size int, a, b *client, seenA, seenB map[requestID]bool) error {
	r := a.log
	data, id, err := makePayload(cycle, seq, size)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(data)
	ref := fmt.Sprintf("seq=%d id=%x sha256=%x", seq, id.token, digest)
	if err := a.sendData(ctx, b, data); err != nil {
		return err
	}
	start := a.limiter.last
	deadline := start.Add(3 * time.Second)
	r.EchoSent++
	r.BytesSent += len(data)
	r.add(cycle, "A", "Send", "request", ref, 0)
	returned, err := b.receiveData(ctx, deadline, a, id, seenB)
	if err == nil {
		r.add(cycle, "B", "Data", "request_received", ref, 0)
		err = b.sendData(ctx, a, returned)
		if err == nil {
			r.add(cycle, "B", "Send", "echo", ref, 0)
			returned, err = a.receiveData(ctx, deadline, b, id, seenA)
		}
	}
	if err != nil {
		switch {
		case ctx.Err() != nil || errors.Is(err, errBudget):
			r.EchoCancelled++
			r.add(cycle, "A", "Echo", "cancelled", ref, 0)
			return err
		case errors.Is(err, context.DeadlineExceeded):
			r.EchoTimeout++
			r.add(cycle, "A", "Echo", "timeout", ref, 0)
			return nil
		default:
			r.EchoErrors++
			r.add(cycle, "A", "Echo", "io_error", ref, 0)
			return err
		}
	}
	if classify(returned, data, id, nil) != "match" {
		r.EchoMismatch++
		r.add(cycle, "A", "Echo", "mismatch", ref, 0)
		return nil
	}

	elapsed := float64(time.Since(start).Microseconds()) / 1000
	r.Latencies = append(r.Latencies, elapsed)
	r.EchoVerified++
	r.BytesVerified += len(data)
	r.add(cycle, "A", "Echo", "verified", ref, 0)
	return nil
}
