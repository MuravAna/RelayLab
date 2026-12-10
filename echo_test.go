package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestPayloadClassification(t *testing.T) {
	data, id, err := makePayload(1, 1, 512)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := makePayload(2, 1, 512)
	if err != nil {
		t.Fatal(err)
	}
	damaged := bytes.Clone(data)
	damaged[len(damaged)-1] ^= 1
	for _, test := range []struct {
		got  []byte
		seen map[requestID]bool
		want string
	}{
		{data, nil, "match"},
		{data, map[requestID]bool{id: true}, "duplicate"},
		{damaged, nil, "mismatch"},
		{other, nil, "foreign_id"},
		{data[:5], nil, "invalid"},
	} {
		if got := classify(test.got, data, id, test.seen); got != test.want {
			t.Errorf("want %s, got %s", test.want, got)
		}
	}
}

func TestDatagramLimitsAndCancelledSend(t *testing.T) {
	listener, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx := context.Background()
	l := limiter{interval: 50 * time.Millisecond, operations: 900, total: 900, budget: 1000}
	if err := l.send(ctx, conn, []byte{1}, false); !errors.Is(err, errBudget) {
		t.Fatalf("ordinary budget: %v", err)
	}
	if err := l.send(ctx, conn, make([]byte, 1201), true); err == nil {
		t.Fatal("oversize cleanup accepted")
	}
	if err := l.send(ctx, conn, []byte{1}, true); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := l.send(cancelled, conn, []byte{1}, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled send: %v", err)
	}
	if err := l.send(ctx, conn, []byte{1}, true); err != nil || l.last.Sub(l.first) < 50*time.Millisecond {
		t.Fatalf("limiter interval %v, error %v", l.last.Sub(l.first), err)
	}
	l.total = 1000
	if err := l.send(ctx, conn, []byte{1}, true); !errors.Is(err, errBudget) {
		t.Fatalf("hard budget: %v", err)
	}
}

func TestCLIRejectsTargetsAndInvalidLimits(t *testing.T) {
	for _, args := range [][]string{{"--server", "192.0.2.1:3478"}, {"--rate", "21"}, {"--size", "513"}, {"--profile", "unknown"}} {
		if _, err := parseConfig(args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}

func TestCoturnRequiresPermissionOnReceiver(t *testing.T) {
	if os.Getenv("RELAYLAB_LOOPBACK_TEST") != "1" {
		t.Skip("requires the isolated coturn loopback fixture")
	}
	cfg, err := parseConfig([]string{"--loopback"})
	if err != nil {
		t.Fatal(err)
	}
	u, p, err := credentials()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	r := report{started: time.Now()}
	l := limiter{interval: 100 * time.Millisecond, budget: 1000}
	a, err := newClient("A", cfg.local, cfg.server, &l, &r, u, p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newClient("B", cfg.local, cfg.server, &l, &r, u, p)
	if err != nil {
		a.conn.Close()
		t.Fatal(err)
	}
	for _, c := range []*client{a, b} {
		defer c.conn.Close()
		defer func(c *client) {
			if c.mayExist {
				cleanup, stop := context.WithTimeout(context.Background(), 2*time.Second)
				defer stop()
				if err := c.refresh(cleanup, 1, 0); err != nil {
					t.Errorf("cleanup %s: %v", c.name, err)
				}
			}
		}(c)
		if err := c.allocate(ctx, 1); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.permission(ctx, 1, b); err != nil {
		t.Fatal(err)
	}
	payload, id, err := makePayload(1, 1, 64)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.sendData(ctx, b, payload); err != nil {
		t.Fatal(err)
	}
	if _, err := b.receiveData(ctx, time.Now().Add(450*time.Millisecond), a, id, map[requestID]bool{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("observed data without B permission: %v", err)
	}
	if err := b.permission(ctx, 1, a); err != nil {
		t.Fatal(err)
	}
	if err := a.sendData(ctx, b, payload); err != nil {
		t.Fatal(err)
	}
	received, err := b.receiveData(ctx, time.Now().Add(750*time.Millisecond), a, id, map[requestID]bool{})
	if err != nil || !bytes.Equal(received, payload) {
		t.Fatalf("expected delivery with both permissions: %v", err)
	}
}
