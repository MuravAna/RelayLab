package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"
)

var version = "dev"
var commit = "local"
var errEchoVerification = errors.New("one or more echo attempts did not verify")

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	cfg, err := parseConfig(args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if cfg.dry {
		fmt.Printf("profile=%s target=%s source=%s cycles=%d echo/cycle=%d payload=%d max_udp/s=%d\n",
			cfg.profile, cfg.server, cfg.local, cfg.cycles, cfg.count, cfg.size, cfg.rate)
		return 0
	}
	user, pass, err := credentials()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}

	start := time.Now()
	signalCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	operations, cancel := context.WithDeadline(signalCtx, start.Add(60*time.Second))
	defer cancel()

	r := report{Version: version, Commit: commit, Profile: cfg.profile, Server: cfg.server.String(), PayloadSize: cfg.size,
		Stop: "completed", started: start, Events: []event{}}
	l := limiter{interval: (time.Second + time.Duration(cfg.rate) - 1) / time.Duration(cfg.rate), budget: 1000}
	ports := make(map[int]bool)
	for cycle := 1; cycle <= cfg.cycles && operations.Err() == nil; cycle++ {
		r.CyclesStarted++
		before := r.Unconfirmed
		err = runCycle(operations, start.Add(110*time.Second), cfg, &l, &r, user, pass, cycle, ports)
		switch {
		case signalCtx.Err() != nil:
			r.Stop = "signal"
		case operations.Err() != nil:
			r.Stop = "operation_deadline"
		case errors.Is(err, errBudget):
			r.Stop = "datagram_budget"
		case err != nil:
			r.Stop = "cycle_error"
		case r.Unconfirmed > before:
			r.Stop = "cleanup_unconfirmed"
		}
		if err != nil {
			r.add(cycle, "", "cycle", "error", err.Error(), 0)
		}
		switch r.Stop {
		case "signal", "operation_deadline", "datagram_budget":
			r.CyclesCancelled++
		case "completed":
			r.CyclesSuccess++
		default:
			r.CyclesFailed++
		}
		if r.Stop == "cycle_error" && errors.Is(err, errEchoVerification) && r.Unconfirmed == before && cycle < cfg.cycles {
			r.Stop = "completed"
			continue
		}
		if r.Stop != "completed" {
			break
		}
	}
	if r.Stop == "completed" && r.CyclesStarted != cfg.cycles {
		r.Stop = "operation_deadline"
		if signalCtx.Err() != nil {
			r.Stop = "signal"
		}
	}
	if r.Stop == "completed" && r.CyclesFailed > 0 {
		r.Stop = "echo_failed"
	}
	r.finish(&l)
	r.summary()
	if err := r.save(cfg.path); err != nil {
		fmt.Fprintln(os.Stderr, "report:", err)
		return 1
	}
	if r.Stop == "signal" {
		return 130
	}
	if r.Stop != "completed" {
		return 1
	}
	return 0
}

func runCycle(ctx context.Context, deadline time.Time, cfg config, l *limiter, r *report, user, pass string, cycle int, ports map[int]bool) error {
	clients := make([]*client, 0, 2)
	defer func() {
		cleanup, cancel := context.WithDeadline(context.Background(), earlier(deadline, time.Now().Add(10*time.Second)))
		defer cancel()
		for _, c := range clients {
			if c.mayExist {
				known := c.allocationConfirmed
				if !known {
					r.UnverifiedAllocates++
				}
				if err := c.refresh(cleanup, cycle, 0); err != nil {
					r.Unconfirmed++
					r.add(cycle, c.name, "Refresh(0)", "cleanup_unconfirmed", err.Error(), c.lastLifetime)
				} else if known {
					r.Deleted++
				} else {
					r.UnverifiedAbsent++
				}
			}
			c.conn.Close()
		}
	}()
	for _, name := range []string{"A", "B"} {
		c, err := openUnusedPort(name, cfg, l, r, user, pass, ports)
		if err != nil {
			return err
		}
		clients = append(clients, c)
		r.add(cycle, name, "UDP socket", "opened", c.conn.LocalAddr().String(), 0)
		if cycle == 1 {
			if err := c.binding(ctx, cycle); err != nil {
				return err
			}
		}
		if err := c.allocate(ctx, cycle); err != nil {
			return err
		}
		r.ActivePeak = max(r.ActivePeak, len(clients))
	}
	a, b := clients[0], clients[1]
	if a.relay == b.relay || a.conn.LocalAddr().String() == b.conn.LocalAddr().String() {
		return errors.New("socket or relay address collision")
	}
	if cfg.count == 0 {
		return nil
	}
	for i, c := range clients {
		if err := c.permission(ctx, cycle, clients[1-i]); err != nil {
			return err
		}
	}
	seenA, seenB := map[requestID]bool{}, map[requestID]bool{}
	before := r.EchoVerified
	refreshAfter := cfg.count
	if cfg.profile == "stable" {
		refreshAfter = cfg.count / 2
	}
	for seq := 1; seq <= cfg.count; seq++ {
		if err := echo(ctx, cycle, seq, cfg.size, a, b, seenA, seenB); err != nil {
			return err
		}
		if seq == refreshAfter {
			for _, c := range clients {
				if err := c.refresh(ctx, cycle, 30); err != nil {
					return err
				}
			}
		}
	}
	if r.EchoVerified-before != cfg.count {
		return errEchoVerification
	}
	return nil
}

func openUnusedPort(name string, cfg config, l *limiter, r *report, user, pass string, ports map[int]bool) (*client, error) {
	for attempt := 0; attempt < 8; attempt++ {
		c, err := newClient(name, cfg.local, cfg.server, l, r, user, pass)
		if err != nil {
			return nil, err
		}
		port := c.conn.LocalAddr().(*net.UDPAddr).Port
		if !ports[port] {
			ports[port] = true
			return c, nil
		}
		c.conn.Close()
	}
	return nil, errors.New("could not select a fresh UDP port")
}
