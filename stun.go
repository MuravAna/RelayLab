package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/pion/stun/v3"
)

const cookie = 0x2112A442

func packet(method stun.Method, class stun.MessageClass, attrs ...stun.Setter) (*stun.Message, error) {
	header := stun.NewType(method, class)
	setters := []stun.Setter{stun.TransactionID, header}
	return stun.Build(append(setters, attrs...)...)
}

type attribute struct {
	kind  stun.AttrType
	value []byte
}

func (a attribute) AddTo(m *stun.Message) error {
	m.Add(a.kind, a.value)
	return nil
}

func integer(kind stun.AttrType, n uint32) attribute {
	return attribute{kind, binary.BigEndian.AppendUint32(nil, n)}
}

func lifetime(m *stun.Message) (uint32, error) {
	raw, err := m.Get(stun.AttrLifetime)
	if err != nil || len(raw) != 4 {
		return 0, errors.New("invalid LIFETIME")
	}
	return binary.BigEndian.Uint32(raw), nil
}

type peerAddress netip.AddrPort

func (p peerAddress) AddTo(m *stun.Message) error {
	peer := netip.AddrPort(p)
	address := stun.XORMappedAddress{IP: net.IP(peer.Addr().AsSlice()), Port: int(peer.Port())}
	return address.AddToAs(m, stun.AttrXORPeerAddress)
}

func address(m *stun.Message, kind stun.AttrType) (netip.AddrPort, error) {
	raw, err := m.Get(kind)
	if err != nil || len(raw) != 8 || raw[0] != 0 || raw[1] != 1 {
		return netip.AddrPort{}, fmt.Errorf("invalid IPv4 %s", kind)
	}
	var addr stun.XORMappedAddress
	if err := addr.GetFromAs(m, kind); err != nil || addr.Port == 0 {
		return netip.AddrPort{}, fmt.Errorf("invalid IPv4 %s", kind)
	}
	ip, ok := netip.AddrFromSlice(addr.IP)
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("invalid IP in %s", kind)
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(addr.Port)), nil
}

func decode(raw []byte) (*stun.Message, error) {
	if len(raw) < 20 || raw[0]&0xc0 != 0 || binary.BigEndian.Uint32(raw[4:8]) != cookie {
		return nil, errors.New("invalid STUN header")
	}
	length := int(binary.BigEndian.Uint16(raw[2:4]))
	if length%4 != 0 || len(raw) != 20+length {
		return nil, errors.New("invalid STUN message length")
	}
	m := new(stun.Message)
	if err := stun.Decode(raw, m); err != nil {
		return nil, err
	}
	seen := map[stun.AttrType]bool{}
	for i, a := range m.Attributes {
		if a.Type.Required() {
			switch a.Type {
			case stun.AttrMessageIntegrity, stun.AttrErrorCode, stun.AttrUnknownAttributes,
				stun.AttrRealm, stun.AttrNonce, stun.AttrXORMappedAddress, stun.AttrLifetime,
				stun.AttrXORPeerAddress, stun.AttrData, stun.AttrXORRelayedAddress:
			default:
				return nil, fmt.Errorf("unsupported required attribute 0x%04x", uint16(a.Type))
			}
			if seen[a.Type] {
				return nil, fmt.Errorf("duplicate required attribute %s", a.Type)
			}
		}
		if a.Type == stun.AttrFingerprint && (i != len(m.Attributes)-1 || seen[a.Type]) {
			return nil, errors.New("invalid FINGERPRINT position")
		}
		if seen[stun.AttrMessageIntegrity] && a.Type != stun.AttrFingerprint {
			return nil, errors.New("attribute after MESSAGE-INTEGRITY")
		}
		seen[a.Type] = true
	}
	if seen[stun.AttrFingerprint] {
		if err := stun.Fingerprint.Check(m); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func matches(m, request *stun.Message) bool {
	return m.TransactionID == request.TransactionID && m.Type.Method == request.Type.Method &&
		(m.Type.Class == stun.ClassSuccessResponse || m.Type.Class == stun.ClassErrorResponse)
}
