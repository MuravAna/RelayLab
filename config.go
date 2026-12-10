package main

import (
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

type config struct {
	profile string
	server  netip.AddrPort
	local   netip.Addr
	cycles  int
	count   int
	size    int
	rate    int
	path    string
	dry     bool
}

func parseConfig(args []string) (config, error) {
	var c config
	var loopback bool
	flags := flag.NewFlagSet("relaylab", flag.ContinueOnError)
	flags.StringVar(&c.profile, "profile", "churn", "diagnose, echo, smoke, stable, churn")
	flags.IntVar(&c.size, "size", 256, "payload length in bytes (64–512)")
	flags.IntVar(&c.rate, "rate", 5, "maximum total client datagrams per second (1–20)")
	flags.StringVar(&c.path, "out", "relaylab.json", "JSON report path")
	flags.BoolVar(&c.dry, "dry-run", false, "show the local target and limits without network I/O")
	flags.BoolVar(&loopback, "loopback", false, "use the separately isolated loopback test fixture")
	if err := flags.Parse(args); err != nil {
		return c, err
	}
	if flags.NArg() != 0 || c.path == "" || c.rate < 1 || c.rate > 20 || c.size < 64 || c.size > 512 {
		return c, errors.New("invalid arguments (see --help)")
	}
	switch c.profile {
	case "diagnose":
		c.cycles, c.count = 1, 0
	case "echo":
		c.cycles, c.count = 1, 5
	case "smoke":
		c.cycles, c.count = 2, 3
	case "stable":
		c.cycles, c.count = 1, 50
	case "churn":
		c.cycles, c.count = 10, 5
	default:
		return c, errors.New("unknown profile (see --help)")
	}
	server := "10.77.34.2:3478"
	local := "10.77.34.3"
	if loopback {
		server, local = "127.0.0.1:3478", "127.0.0.1"
	}
	c.server, c.local = netip.MustParseAddrPort(server), netip.MustParseAddr(local)
	return c, nil
}

func credentials() (string, string, error) {
	user := os.Getenv("RELAYLAB_USER")
	pass := os.Getenv("RELAYLAB_PASSWORD")
	if user == "" && pass == "" {
		raw, err := os.ReadFile("/run/secrets/turn_credentials")
		if err == nil {
			fields := strings.SplitN(strings.TrimSpace(string(raw)), ":", 2)
			if len(fields) == 2 {
				user, pass = fields[0], fields[1]
			}
		}
	}
	if user != "relaylab" || len(pass) < 16 || len(pass) > 128 ||
		strings.ContainsAny(pass, ":\r\n\t ") {
		return "", "", fmt.Errorf("set local test credentials via RELAYLAB_USER/RELAYLAB_PASSWORD or the Compose secret")
	}
	return user, pass, nil
}
