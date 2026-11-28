package session

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/GaryLeutheuser/sshpair/internal/wire"
)

type rig struct {
	codes    chan CodeReq
	shown    chan string
	wrong    chan int
	addr     string
	hostDone chan error
	joinDone chan error
	joined   Joined
	gotKey   ssh.PublicKey
	gotName  string
	pub      string
}

func start(t *testing.T) *rig {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	edpub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(edpub)
	r := &rig{
		codes: make(chan CodeReq), shown: make(chan string, 8), wrong: make(chan int, 8),
		addr: ln.Addr().String(), hostDone: make(chan error, 1), joinDone: make(chan error, 1),
		pub: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " sshpair-fedora",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	go func() {
		_, err := Host(ctx, ln, HostConfig{
			Name:  "my-mac",
			Info:  wire.HostInfo{User: "alex", Hostname: "my-mac.local", Alias: "mac", HostKeys: []string{"ssh-ed25519 AAAAhost"}},
			Codes: r.codes,
			AddKey: func(pub ssh.PublicKey, name string) error {
				r.gotKey, r.gotName = pub, name
				return nil
			},
		})
		r.hostDone <- err
	}()
	go func() {
		j, err := Join(ctx, r.addr, JoinConfig{
			Name: "Fedora", OS: "linux", Pub: r.pub,
			ShowCode: func(code, host string, try int) { r.shown <- code },
			Wrong:    func(left int) { r.wrong <- left },
		})
		r.joined = j
		r.joinDone <- err
	}()
	return r
}

func (r *rig) enter(t *testing.T, code string) Result {
	t.Helper()
	reply := make(chan Result, 1)
	r.codes <- CodeReq{Code: code, Reply: reply}
	select {
	case res := <-reply:
		return res
	case <-time.After(10 * time.Second):
		t.Fatal("no reply to code")
		return Result{}
	}
}

func (r *rig) nextCode(t *testing.T) string {
	t.Helper()
	select {
	case c := <-r.shown:
		return c
	case <-time.After(10 * time.Second):
		t.Fatal("joiner showed no code")
		return ""
	}
}

func wrongFor(code string) string {
	if code == "000000" {
		return "111111"
	}
	return "000000"
}

func TestPairing(t *testing.T) {
	r := start(t)
	code := r.nextCode(t)
	res := r.enter(t, code[:3]+" "+code[3:])
	if res.Err != nil || res.Joiner != "fedora" {
		t.Fatalf("enter: %+v", res)
	}
	if err := <-r.hostDone; err != nil {
		t.Fatalf("host: %v", err)
	}
	if err := <-r.joinDone; err != nil {
		t.Fatalf("join: %v", err)
	}
	if r.gotName != "fedora" || !strings.HasPrefix(r.pub, r.gotKey.Type()) {
		t.Fatalf("key stored as %q %v", r.gotName, r.gotKey)
	}
	if r.joined.Info.User != "alex" || r.joined.Info.Alias != "mac" || r.joined.IP != "127.0.0.1" {
		t.Fatalf("joined: %+v", r.joined)
	}
}

func TestWrongThenRight(t *testing.T) {
	r := start(t)
	code := r.nextCode(t)
	if res := r.enter(t, wrongFor(code)); res.Err == nil {
		t.Fatal("wrong code accepted")
	}
	if left := <-r.wrong; left != 2 {
		t.Fatalf("tries left %d", left)
	}
	code2 := r.nextCode(t) // the joiner shows a fresh code after a miss
	if res := r.enter(t, code2); res.Err != nil {
		t.Fatalf("right code after wrong: %v", res.Err)
	}
	if err := <-r.joinDone; err != nil {
		t.Fatal(err)
	}
}

func TestLockout(t *testing.T) {
	r := start(t)
	var last Result
	for i := 0; i < 3; i++ {
		code := r.nextCode(t)
		last = r.enter(t, wrongFor(code))
	}
	if last.Err != ErrLocked {
		t.Fatalf("third wrong code: %v", last.Err)
	}
	if err := <-r.hostDone; err != ErrLocked {
		t.Fatalf("host: %v", err)
	}
	if err := <-r.joinDone; err == nil {
		t.Fatal("joiner paired after lockout")
	}
	if r.gotKey != nil {
		t.Fatal("key stored after lockout")
	}
}

func TestNoJoinerYet(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	codes := make(chan CodeReq)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Host(ctx, ln, HostConfig{Codes: codes, AddKey: func(ssh.PublicKey, string) error { return nil }})
	reply := make(chan Result, 1)
	codes <- CodeReq{Code: "123456", Reply: reply}
	if res := <-reply; res.Err != ErrNoJoiner {
		t.Fatalf("got %v", res.Err)
	}
	codes <- CodeReq{Code: "12345", Reply: reply}
	if res := <-reply; res.Err != ErrBadFormat {
		t.Fatalf("got %v", res.Err)
	}
}
