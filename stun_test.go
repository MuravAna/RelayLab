package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/pion/stun/v3"
)

func TestSTUNHeaderTLVAndCorrelation(t *testing.T) {
	peer := netip.MustParseAddrPort("10.77.34.2:49169")
	req, err := packet(stun.MethodBinding, stun.ClassRequest)
	if err != nil {
		t.Fatal(err)
	}
	builder := func(kind stun.MessageType, opts ...stun.Setter) *stun.Message {
		t.Helper()
		m, err := stun.Build(append([]stun.Setter{stun.NewTransactionIDSetter(req.TransactionID), kind}, opts...)...)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	sample := builder(stun.BindingSuccess, peerAddress(peer), attribute{0x8070, []byte{1, 2, 3}}, stun.Fingerprint)
	m, err := decode(sample.Raw)
	if err != nil || !matches(m, req) {
		t.Fatalf("valid padded response: %v", err)
	}
	got, err := address(m, stun.AttrXORPeerAddress)
	if err != nil || got != peer {
		t.Fatalf("XOR address %v: %v", got, err)
	}
	for name, index := range map[string]int{"top bits": 0, "length": 3, "cookie": 4, "fingerprint": len(sample.Raw) - 1} {
		raw := bytes.Clone(sample.Raw)
		raw[index] ^= 0x80
		if _, err := decode(raw); err == nil {
			t.Errorf("%s should fail", name)
		}
	}
	truncated := bytes.Clone(sample.Raw[:len(sample.Raw)-4])
	truncated[3] -= 4
	if _, err := decode(truncated); err == nil {
		t.Fatal("truncated TLV accepted")
	}
	if _, err := decode(builder(stun.BindingSuccess, attribute{0x006f, nil}).Raw); err == nil {
		t.Fatal("required attribute accepted")
	}
	m.TransactionID[0] ^= 1
	if matches(m, req) || matches(builder(stun.NewType(stun.MethodRefresh, stun.ClassSuccessResponse)), req) ||
		matches(builder(stun.BindingRequest), req) {
		t.Fatal("correlation accepted wrong transaction ID, method or class")
	}
}

func TestIntegrityAndLimitedStaleNonce(t *testing.T) {
	for _, succeed := range []bool{true, false} {
		name := "terminal_438"
		if succeed {
			name = "retry_succeeds"
		}
		t.Run(name, func(t *testing.T) {
			server, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			server.SetDeadline(time.Now().Add(2 * time.Second))
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			r := report{started: time.Now()}
			l := limiter{interval: time.Millisecond, budget: 1000}
			c, err := newClient("A", netip.MustParseAddr("127.0.0.1"), server.LocalAddr().(*net.UDPAddr).AddrPort(), &l, &r, "relaylab", "fixture-password")
			if err != nil {
				t.Fatal(err)
			}
			defer c.conn.Close()
			c.nonce = stun.NewNonce("first")
			finished := make(chan error, 1)
			go func() { finished <- staleNonceFixture(server, c.key, succeed) }()
			m, err := c.authenticated(ctx, 1, stun.MethodRefresh, false, integer(stun.AttrLifetime, 30))
			if err != nil {
				t.Fatal(err)
			}
			want := 438
			if succeed {
				want = 0
			}
			if code := errorCode(m); code != want || l.total != 2 || len(r.Events) != 1 || r.Events[0].Result != "438_retry" {
				t.Fatalf("code=%d, sends=%d, events=%v", code, l.total, r.Events)
			}
			if err := <-finished; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func staleNonceFixture(server *net.UDPConn, key stun.MessageIntegrity, succeed bool) error {
	var firstID [12]byte
	for n, wantNonce := range []string{"first", "second"} {
		raw := make([]byte, 1200)
		size, from, err := server.ReadFromUDP(raw)
		if err != nil {
			return err
		}
		req := new(stun.Message)
		if err := stun.Decode(raw[:size], req); err != nil {
			return err
		}
		var nonce stun.Nonce
		if err := nonce.GetFrom(req); err != nil || string(nonce) != wantNonce || n > 0 && req.TransactionID == firstID {
			return errors.New("invalid nonce or transaction ID on retry")
		}
		firstID = req.TransactionID
		if err := key.Check(req); err != nil {
			return err
		}
		id := stun.NewTransactionIDSetter(req.TransactionID)
		if n == 1 && succeed {
			kind := stun.NewType(stun.MethodRefresh, stun.ClassSuccessResponse)
			// A correlated success with a bad signature is ignored before the genuine answer.
			fakeKey := stun.NewShortTermIntegrity("wrong")
			bad, err := stun.Build(id, kind, integer(stun.AttrLifetime, 30), fakeKey, stun.Fingerprint)
			if err != nil {
				return err
			}
			if n, err := server.WriteToUDP(bad.Raw, from); err != nil || n != len(bad.Raw) {
				return errors.Join(io.ErrShortWrite, err)
			}
			good, err := stun.Build(id, kind, integer(stun.AttrLifetime, 30), key, stun.Fingerprint)
			if err != nil {
				return err
			}
			_, err = server.WriteToUDP(good.Raw, from)
			return err
		}
		kind := stun.NewType(stun.MethodRefresh, stun.ClassErrorResponse)
		challenge, err := stun.Build(id, kind, stun.ErrorCodeAttribute{Code: 438, Reason: []byte("Stale Nonce")},
			stun.NewRealm(realm), stun.NewNonce("second"), stun.Fingerprint)
		if err != nil {
			return err
		}
		if _, err := server.WriteToUDP(challenge.Raw, from); err != nil {
			return err
		}
	}
	return nil
}
