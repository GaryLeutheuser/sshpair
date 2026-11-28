package session

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/GaryLeutheuser/sshpair/internal/pake"
	"github.com/GaryLeutheuser/sshpair/internal/wire"
)

// JoinConfig sets up a join.
type JoinConfig struct {
	Name, OS string
	Pub      string // this computer's SSH public key, authorized_keys format
	// ShowCode is called with each new code; tries counts from 1.
	ShowCode func(code, host string, try int)
	// Wrong is told when the host entered a wrong code.
	Wrong func(triesLeft int)
}

// Joined is what a successful join returns.
type Joined struct {
	HostName string // the host's own name for itself
	Info     wire.HostInfo
	IP       string // the address that reached the host
}

// Join connects to a host at addr (ip:port), shows codes until the host
// enters the right one, sends Pub and returns the host's details.
func Join(ctx context.Context, addr string, cfg JoinConfig) (Joined, error) {
	cert, fp, err := wire.NewCert()
	if err != nil {
		return Joined{}, err
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return Joined{}, fmt.Errorf("can't reach the host at %s: %w", addr, err)
	}
	c, err := wire.Handshake(tls.Client(raw, wire.ClientConfig(cert)), 10*time.Second)
	if err != nil {
		return Joined{}, fmt.Errorf("can't talk to the host at %s: %w", addr, err)
	}
	defer c.Close()
	go func() { <-ctx.Done(); c.Close() }()

	if err := c.Send(wire.Msg{T: "hello", V: wire.Version, Name: cfg.Name, OS: cfg.OS}); err != nil {
		return Joined{}, err
	}
	m, err := c.Recv(15 * time.Second)
	if err != nil {
		return Joined{}, err
	}
	if m.T == "error" {
		return Joined{}, errors.New(m.Text)
	}
	if m.T != "hello" {
		return Joined{}, fmt.Errorf("unexpected reply %q from the host", m.T)
	}
	hostName := m.Name

	failures := 0
	for try := 1; ; try++ {
		code := pake.NewCode()
		cfg.ShowCode(code, hostName, try)
		// Wait for the host to try a code; rotate it when it expires.
		m, err := c.Recv(pake.CodeTTL)
		if errors.Is(err, wire.ErrTimeout) {
			continue
		}
		if err != nil {
			return Joined{}, err
		}
		switch m.T {
		case "error":
			return Joined{}, errors.New(m.Text)
		case "pake":
		default:
			return Joined{}, fmt.Errorf("unexpected message %q from the host", m.T)
		}
		// The code is spent from here on, whatever the outcome.
		msgB, jmac, verify, err := pake.Respond(code, c.PeerFP, fp, m.A)
		if err != nil {
			return Joined{}, fmt.Errorf("the host sent a broken handshake: %w", err)
		}
		if err := c.Send(wire.Msg{T: "pake", B: msgB, MAC: jmac}); err != nil {
			return Joined{}, err
		}
		m, err = c.Recv(30 * time.Second)
		if err != nil {
			return Joined{}, err
		}
		switch m.T {
		case "bad":
			failures++
			if failures >= pake.MaxFailures {
				return Joined{}, errors.New("too many wrong codes; run `sshpair join` again")
			}
			if cfg.Wrong != nil {
				cfg.Wrong(pake.MaxFailures - failures)
			}
			continue
		case "error":
			return Joined{}, errors.New(m.Text)
		case "ok":
		default:
			return Joined{}, fmt.Errorf("unexpected message %q from the host", m.T)
		}
		if err := verify(m.MAC); err != nil {
			c.Send(wire.Msg{T: "error", Text: "your proof didn't match"})
			return Joined{}, errors.New("the host's proof didn't match: someone may be interfering, so nothing was sent")
		}
		if err := c.Send(wire.Msg{T: "key", Pub: cfg.Pub}); err != nil {
			return Joined{}, err
		}
		m, err = c.Recv(30 * time.Second)
		if err != nil {
			return Joined{}, err
		}
		if m.T == "error" {
			return Joined{}, errors.New(m.Text)
		}
		if m.T != "info" || m.Info == nil {
			return Joined{}, fmt.Errorf("unexpected message %q from the host", m.T)
		}
		c.Send(wire.Msg{T: "done"})
		return Joined{HostName: hostName, Info: *m.Info, IP: c.RemoteIP()}, nil
	}
}
