package main

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/pion/stun/v3"
)

const maxDatagram = 1200

var errBudget = errors.New("UDP datagram budget exhausted")

type limiter struct {
	interval   time.Duration
	next       time.Time
	first      time.Time
	last       time.Time
	total      int
	operations int
	cleanup    int
	budget     int
}

func (l *limiter) send(ctx context.Context, conn *net.UDPConn, raw []byte, cleanup bool) error {
	if len(raw) > maxDatagram {
		return errors.New("UDP datagram exceeds 1200 bytes")
	}
	if l.total >= l.budget || (!cleanup && l.operations >= l.budget-100) {
		return errBudget
	}
	if delay := time.Until(l.next); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	at := time.Now()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetWriteDeadline(deadline); err != nil {
			return err
		}
	}
	if _, err := conn.Write(raw); err != nil {
		return err
	}
	l.total++
	if cleanup {
		l.cleanup++
	} else {
		l.operations++
	}
	l.next = at.Add(l.interval)
	if l.first.IsZero() {
		l.first = at
	}
	l.last = at
	return nil
}

func (c *client) receive(ctx context.Context, until time.Time) (*stun.Message, error) {
	raw := make([]byte, maxDatagram+1)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !time.Now().Before(until) {
			return nil, context.DeadlineExceeded
		}
		deadline := earlier(until, time.Now().Add(60*time.Millisecond))
		if limit, ok := ctx.Deadline(); ok {
			deadline = earlier(deadline, limit)
		}
		if err := c.conn.SetReadDeadline(deadline); err != nil {
			return nil, err
		}
		n, err := c.conn.Read(raw)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			return nil, err
		}
		m, err := decode(raw[:n])
		if err != nil || n > maxDatagram {
			c.log.Invalid++
			continue
		}
		return m, nil
	}
}

func (c *client) exchange(ctx context.Context, req *stun.Message, cleanup bool, key stun.MessageIntegrity) (*stun.Message, bool, error) {
	sent := false
	for _, rto := range []time.Duration{500 * time.Millisecond, time.Second} {
		if err := c.limiter.send(ctx, c.conn, req.Raw, cleanup); err != nil {
			return nil, sent, err
		}
		sent = true
		until := time.Now().Add(rto)
		for {
			m, err := c.receive(ctx, until)
			if err != nil {
				if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
					break
				}
				return nil, sent, err
			}
			if !matches(m, req) {
				c.log.Invalid++
				continue
			}
			code := errorCode(m)
			unsignedChallenge := (code == 401 || code == 438) && !m.Contains(stun.AttrMessageIntegrity)
			if key != nil && !unsignedChallenge {
				if err := key.Check(m); err != nil {
					c.log.Invalid++
					continue
				}
			}
			return m, sent, nil
		}
	}
	return nil, sent, context.DeadlineExceeded
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
