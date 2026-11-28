// Package session runs one pairing: the host waits for a joiner, the joiner
// shows a code, the person enters it on the host, and once both sides have
// proved they know it the joiner's SSH key and the host's details change hands.
package session

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/GaryLeutheuser/sshpair/internal/pake"
	"github.com/GaryLeutheuser/sshpair/internal/sshfiles"
	"github.com/GaryLeutheuser/sshpair/internal/wire"
)

// MinHelloInterval spaces out joiners, so nobody can flood the host's screen.
const MinHelloInterval = 3 * time.Second

var (
	ErrLocked    = errors.New("too many wrong codes; run `sshpair host` again to pair")
	ErrNoJoiner  = errors.New("no computer is waiting yet: run `sshpair join` on it first")
	ErrBadFormat = errors.New("a code is six digits, like 123456")
)

// CodeReq is one code typed on the host (at its prompt or via `sshpair accept`).
type CodeReq struct {
	Code  string
	Reply chan<- Result
}

// Result answers a CodeReq.
type Result struct {
	Joiner string // the paired computer's name, on success
	Err    error
}

// HostConfig sets up a host run.
type HostConfig struct {
	Info  wire.HostInfo
	Name  string         // this computer's name, sent in hello
	Codes <-chan CodeReq // codes the person enters
	// Waiting is told when a joiner connects and is showing a code.
	Waiting func(name, os, ip string)
	// Left is told when a waiting joiner hangs up before pairing.
	Left func(name string)
	// AddKey stores the joiner's key; name is already cleaned.
	AddKey func(pub ssh.PublicKey, name string) error
}

type joiner struct {
	c        *wire.Conn
	name, os string
}

// Host serves joiners on ln until one pairs (returning its name), the
// context ends, or too many wrong codes are entered.
func Host(ctx context.Context, ln net.Listener, cfg HostConfig) (string, error) {
	cert, fp, err := wire.NewCert()
	if err != nil {
		return "", err
	}
	tln := tls.NewListener(ln, wire.ServerConfig(cert))
	conns := make(chan *wire.Conn)
	var wg sync.WaitGroup
	defer wg.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { <-ctx.Done(); ln.Close() }()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := tln.Accept()
			if err != nil {
				return
			}
			go func() {
				wc, err := wire.Handshake(c.(*tls.Conn), 10*time.Second)
				if err != nil {
					return
				}
				select {
				case conns <- wc:
				case <-ctx.Done():
					wc.Close()
				}
			}()
		}
	}()

	var (
		active    *joiner
		failures  int
		lastHello time.Time
	)
	hangUp := func() {
		if active != nil {
			active.c.Close()
			active = nil
		}
	}
	defer hangUp()
	refuse := func(c *wire.Conn, text string) {
		c.Send(wire.Msg{T: "error", Text: text})
		c.Close()
	}

	for {
		var dead <-chan struct{}
		if active != nil {
			dead = active.c.Dead
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()

		case c := <-conns:
			switch {
			case active != nil:
				go refuse(c, "the host is pairing with another computer right now; try again in a minute")
				continue
			case !lastHello.IsZero() && time.Since(lastHello) < MinHelloInterval:
				go refuse(c, "too soon; wait a few seconds and try again")
				continue
			}
			lastHello = time.Now()
			m, err := c.Recv(10 * time.Second)
			if err != nil || m.T != "hello" {
				c.Close()
				continue
			}
			if m.V != wire.Version {
				go refuse(c, fmt.Sprintf("version mismatch (host speaks %d, you sent %d): use the same sshpair release on both", wire.Version, m.V))
				continue
			}
			if err := c.Send(wire.Msg{T: "hello", V: wire.Version, Name: cfg.Name, Alias: cfg.Info.Alias}); err != nil {
				c.Close()
				continue
			}
			active = &joiner{c: c, name: sshfiles.CleanName(m.Name), os: m.OS}
			if cfg.Waiting != nil {
				cfg.Waiting(active.name, active.os, c.RemoteIP())
			}

		case <-dead:
			if cfg.Left != nil {
				cfg.Left(active.name)
			}
			hangUp()

		case req := <-cfg.Codes:
			code := pake.Normalize(req.Code)
			switch {
			case !pake.Valid(code):
				req.Reply <- Result{Err: ErrBadFormat}
				continue
			case active == nil:
				req.Reply <- Result{Err: ErrNoJoiner}
				continue
			}
			name, err := attempt(active, code, fp, cfg)
			if err == nil {
				req.Reply <- Result{Joiner: name}
				return name, nil
			}
			if errors.Is(err, pake.ErrBadCode) {
				failures++
				if failures >= pake.MaxFailures {
					active.c.Send(wire.Msg{T: "error", Text: "too many wrong codes; the host stopped pairing"})
					req.Reply <- Result{Err: ErrLocked}
					return "", ErrLocked
				}
				req.Reply <- Result{Err: fmt.Errorf("wrong code; %s now shows a new one (%d tries left)", active.name, pake.MaxFailures-failures)}
				continue
			}
			req.Reply <- Result{Err: err}
			hangUp()
		}
	}
}

// attempt runs one code against the waiting joiner, and on a match takes its
// key and sends the host's details.
func attempt(j *joiner, code, fp string, cfg HostConfig) (string, error) {
	msgA, ini, err := pake.Start(code, fp, j.c.PeerFP)
	if err != nil {
		return "", err
	}
	if err := j.c.Send(wire.Msg{T: "pake", A: msgA}); err != nil {
		return "", err
	}
	m, err := j.c.Recv(30 * time.Second)
	if err != nil {
		return "", err
	}
	if m.T != "pake" {
		return "", fmt.Errorf("%s sent %q instead of its answer", j.name, m.T)
	}
	hostMAC, err := ini.Finish(m.B, m.MAC)
	if err != nil {
		j.c.Send(wire.Msg{T: "bad"})
		return "", pake.ErrBadCode
	}
	if err := j.c.Send(wire.Msg{T: "ok", MAC: hostMAC}); err != nil {
		return "", err
	}
	m, err = j.c.Recv(30 * time.Second)
	if err != nil {
		return "", err
	}
	if m.T != "key" {
		return "", fmt.Errorf("%s stopped after the code matched: %s", j.name, strings.TrimSpace(m.Text))
	}
	pub, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(m.Pub))
	if err != nil || len(opts) > 0 || len(strings.TrimSpace(string(rest))) > 0 {
		j.c.Send(wire.Msg{T: "error", Text: "the host couldn't read your SSH key"})
		return "", fmt.Errorf("%s sent an unusable SSH key", j.name)
	}
	if err := cfg.AddKey(pub, j.name); err != nil {
		j.c.Send(wire.Msg{T: "error", Text: "the host couldn't save your key: " + err.Error()})
		return "", err
	}
	info := cfg.Info
	if err := j.c.Send(wire.Msg{T: "info", Info: &info}); err != nil {
		return "", err
	}
	// Give the joiner a moment to read before we hang up.
	j.c.Recv(5 * time.Second)
	return j.name, nil
}
