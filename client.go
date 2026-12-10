package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/pion/stun/v3"
)

const realm = "relaylab.test"

type client struct {
	name                string
	conn                *net.UDPConn
	server              netip.AddrPort
	limiter             *limiter
	log                 *report
	username            string
	key                 stun.MessageIntegrity
	nonce               stun.Nonce
	relay               netip.AddrPort
	lastLifetime        uint32
	mayExist            bool
	allocationConfirmed bool
}

func newClient(name string, local netip.Addr, server netip.AddrPort, l *limiter, report *report, username, password string) (*client, error) {
	conn, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)), net.UDPAddrFromAddrPort(server))
	if err != nil {
		return nil, err
	}
	key := stun.NewLongTermIntegrity(username, realm, password)
	return &client{name: name, conn: conn, server: server, limiter: l, log: report, username: username, key: key}, nil
}

func errorCode(m *stun.Message) int {
	if m.Type.Class != stun.ClassErrorResponse {
		return 0
	}
	var code stun.ErrorCodeAttribute
	if err := code.GetFrom(m); err != nil {
		return -1
	}
	return int(code.Code)
}

func (c *client) challenge(m *stun.Message) error {
	var nextRealm stun.Realm
	var nonce stun.Nonce
	if err := nextRealm.GetFrom(m); err != nil || string(nextRealm) != realm {
		return errors.New("unexpected TURN realm")
	}
	if err := nonce.GetFrom(m); err != nil || len(nonce) == 0 || len(nonce) > 763 {
		return errors.New("invalid TURN nonce")
	}
	c.nonce = nonce
	return nil
}

func (c *client) authenticated(ctx context.Context, cycle int, method stun.Method, cleanup bool, attrs ...stun.Setter) (*stun.Message, error) {
	for attempt := 0; attempt < 2; attempt++ {
		fields := append([]stun.Setter{}, attrs...)
		fields = append(fields, stun.NewUsername(c.username), stun.NewRealm(realm), c.nonce, c.key, stun.Fingerprint)
		req, err := packet(method, stun.ClassRequest, fields...)
		if err != nil {
			return nil, err
		}
		resp, sent, err := c.exchange(ctx, req, cleanup, c.key)
		if sent && method == stun.MethodAllocate {
			c.mayExist = true
		}
		if err != nil {
			return nil, err
		}
		code := errorCode(resp)
		if code == 438 && attempt == 0 {
			c.log.add(cycle, c.name, method.String(), "438_retry", "", 0)
			if err := c.challenge(resp); err != nil {
				return nil, err
			}
			continue
		}
		if resp.Contains(stun.AttrAlternateServer) || code == 300 {
			return nil, errors.New("TURN redirect rejected")
		}
		return resp, nil
	}
	return nil, errors.New("TURN authentication attempts exhausted")
}

func (c *client) binding(ctx context.Context, cycle int) error {
	req, err := packet(stun.MethodBinding, stun.ClassRequest, stun.Fingerprint)
	if err != nil {
		return err
	}
	resp, _, err := c.exchange(ctx, req, false, nil)
	if err != nil {
		return err
	}
	if code := errorCode(resp); code != 0 {
		return fmt.Errorf("Binding returned %d", code)
	}
	mapped, err := address(resp, stun.AttrXORMappedAddress)
	if err != nil {
		return err
	}
	c.log.add(cycle, c.name, "Binding", "ok", mapped.String(), 0)
	return nil
}

func (c *client) allocate(ctx context.Context, cycle int) error {
	fields := []stun.Setter{
		integer(stun.AttrRequestedTransport, 17<<24),
		integer(stun.AttrLifetime, 30),
	}
	req, err := packet(stun.MethodAllocate, stun.ClassRequest, append(fields, stun.Fingerprint)...)
	if err != nil {
		return err
	}
	resp, sent, err := c.exchange(ctx, req, false, nil)
	if err != nil {
		return err
	}
	if resp.Type.Class == stun.ClassSuccessResponse {
		c.mayExist = sent
		return errors.New("unauthenticated Allocate success rejected")
	}
	if errorCode(resp) != 401 || resp.Contains(stun.AttrAlternateServer) {
		return fmt.Errorf("expected 401 for Allocate, got %d", errorCode(resp))
	}
	if err := c.challenge(resp); err != nil {
		return err
	}
	c.log.add(cycle, c.name, "Allocate", "401_challenge", "", 0)
	resp, err = c.authenticated(ctx, cycle, stun.MethodAllocate, false, fields...)
	if err != nil {
		return err
	}
	if code := errorCode(resp); code != 0 {
		return fmt.Errorf("Allocate returned %d", code)
	}
	c.log.Allocated++
	c.allocationConfirmed = true
	c.lastLifetime, err = lifetime(resp)
	if err != nil || c.lastLifetime == 0 {
		return errors.New("invalid allocated lifetime")
	}
	c.relay, err = address(resp, stun.AttrXORRelayedAddress)
	if err != nil || c.relay.Addr() != c.server.Addr() || c.relay.Port() < 49160 || c.relay.Port() > 49169 {
		return errors.New("relay address outside the lab")
	}
	c.log.add(cycle, c.name, "Allocate", "ok", c.relay.String(), c.lastLifetime)
	return nil
}

func (c *client) permission(ctx context.Context, cycle int, peer *client) error {
	resp, err := c.authenticated(ctx, cycle, stun.MethodCreatePermission, false, peerAddress(peer.relay))
	if err != nil {
		return err
	}
	if code := errorCode(resp); code != 0 {
		return fmt.Errorf("CreatePermission returned %d", code)
	}
	c.log.add(cycle, c.name, "CreatePermission", "ok", peer.relay.String(), 0)
	return nil
}

func (c *client) refresh(ctx context.Context, cycle int, requested uint32) error {
	deleting := requested == 0
	resp, err := c.authenticated(ctx, cycle, stun.MethodRefresh, deleting, integer(stun.AttrLifetime, requested))
	if err != nil {
		return err
	}
	code := errorCode(resp)
	if deleting && code == 437 {
		c.log.add(cycle, c.name, "Refresh(0)", "437_absent", c.relay.String(), 0)
		return nil
	}
	if code != 0 {
		return fmt.Errorf("Refresh returned %d", code)
	}
	actual, err := lifetime(resp)
	if err != nil || deleting != (actual == 0) {
		return errors.New("unexpected Refresh lifetime")
	}
	c.lastLifetime = actual
	method := "Refresh"
	if deleting {
		method = "Refresh(0)"
	}
	c.log.add(cycle, c.name, method, "ok", c.relay.String(), actual)
	return nil
}

func (c *client) sendData(ctx context.Context, peer *client, data []byte) error {
	if !c.relay.IsValid() || !peer.relay.IsValid() || peer == c || c.relay == peer.relay || len(data) > 512 {
		return errors.New("invalid relay pair or payload size")
	}
	msg, err := packet(stun.MethodSend, stun.ClassIndication, peerAddress(peer.relay), attribute{stun.AttrData, data}, stun.Fingerprint)
	if err != nil {
		return err
	}
	return c.limiter.send(ctx, c.conn, msg.Raw, false)
}
