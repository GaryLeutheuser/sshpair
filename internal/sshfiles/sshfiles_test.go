package sshfiles

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func newKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAuthorizedKeys(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".ssh", "authorized_keys")
	other := newKey(t)
	os.MkdirAll(filepath.Dir(p), 0o700)
	os.WriteFile(p, []byte(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(other)))+" herdr-mobile\r\n"), 0o600)

	k := newKey(t)
	now := time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)
	if added, err := AddAuthorizedKey(p, k, "Fedora Box", now); err != nil || !added {
		t.Fatalf("add: %v %v", added, err)
	}
	if added, _ := AddAuthorizedKey(p, k, "fedora-box", now); added {
		t.Fatal("same key added twice")
	}
	if added, _ := AddAuthorizedKey(p, other, "x", now); added {
		t.Fatal("existing untagged key added again")
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	es, _ := ListAuthorized(p)
	if len(es) != 1 || es[0].Name != "fedora-box" || es[0].Date != "2026-11-27" {
		t.Fatalf("list: %+v", es)
	}
	if n, err := Revoke(p, "fedora-box"); n != 1 || err != nil {
		t.Fatalf("revoke: %d %v", n, err)
	}
	got := read(t, p)
	if !strings.Contains(got, "herdr-mobile") || strings.Contains(got, "sshpair:") {
		t.Fatalf("after revoke: %q", got)
	}
}

func TestKnownHosts(t *testing.T) {
	p := filepath.Join(t.TempDir(), "known_hosts")
	os.WriteFile(p, []byte("github.com ssh-ed25519 AAAA\n"), 0o600)
	k1 := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(newKey(t))))
	k2 := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(newKey(t))))
	if err := SetKnownHosts(p, "mac", []string{k1 + " root@mac"}); err != nil {
		t.Fatal(err)
	}
	if err := SetKnownHosts(p, "mac", []string{k2}); err != nil {
		t.Fatal(err)
	}
	got := read(t, p)
	if strings.Count(got, "sshpair-mac ") != 1 || !strings.Contains(got, k2) || !strings.Contains(got, "github.com") {
		t.Fatalf("known_hosts: %q", got)
	}
	RemoveKnownHosts(p, "mac")
	if strings.Contains(read(t, p), "sshpair-mac") {
		t.Fatal("not removed")
	}
}

func TestConfigBlock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config")
	os.WriteFile(p, []byte("Host github.com\n  User git\n\nHost *\n  AddKeysToAgent yes\n"), 0o600)
	h := HostBlock{Alias: "mac", HostName: "my-mac.local", User: "alex", IdentityFile: "~/.ssh/sshpair_ed25519"}
	if err := SetConfigBlock(p, h); err != nil {
		t.Fatal(err)
	}
	got := read(t, p)
	if !strings.HasPrefix(got, "# >>> sshpair mac >>>\nHost mac\n") {
		t.Fatalf("block not on top:\n%s", got)
	}
	h.HostName = "192.168.1.20"
	SetConfigBlock(p, h)
	got = read(t, p)
	if strings.Count(got, "Host mac") != 1 || !strings.Contains(got, "HostName 192.168.1.20") || !strings.Contains(got, "Host *") {
		t.Fatalf("replace:\n%s", got)
	}
	if ok, _ := RemoveConfigBlock(p, "mac"); !ok {
		t.Fatal("remove")
	}
	if got := read(t, p); got != "Host github.com\n  User git\n\nHost *\n  AddKeysToAgent yes\n" {
		t.Fatalf("after remove:\n%q", got)
	}
}

func TestCleanName(t *testing.T) {
	for in, want := range map[string]string{"DESKTOP-AB12": "desktop-ab12", "Alex's PC": "alex-s-pc", "  ": "computer", "a b\nc": "a-b-c"} {
		if got := CleanName(in); got != want {
			t.Errorf("CleanName(%q) = %q, want %q", in, got, want)
		}
	}
}
