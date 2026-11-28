// Package sshfiles reads and edits OpenSSH's own files: authorized_keys on the
// host, known_hosts and ssh_config on the joiner, and the joiner's key.
//
// Everything sshpair writes is tagged so it can be listed and undone:
// authorized_keys lines end in "sshpair:<name> <date>", known_hosts lines use
// the host pattern "sshpair-<alias>", and the ssh_config block sits between
// "# >>> sshpair <alias> >>>" and "# <<< sshpair <alias> <<<".
package sshfiles

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// KeyName is the joiner's dedicated key, so sshpair never touches id_* keys.
const KeyName = "sshpair_ed25519"

// Dir is ~/.ssh (%USERPROFILE%\.ssh on Windows).
func Dir() (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".ssh"), nil
}

var nameRE = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// CleanName turns a computer name into something safe for a comment or alias.
func CleanName(s string) string {
	s = strings.Trim(nameRE.ReplaceAllString(strings.TrimSpace(s), "-"), "-.")
	if len(s) > 40 {
		s = s[:40]
	}
	if s == "" {
		s = "computer"
	}
	return strings.ToLower(s)
}

func readLines(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	s := strings.TrimSuffix(string(b), "\n")
	if s == "" {
		return nil, nil
	}
	return strings.Split(s, "\n"), nil
}

// writeFile replaces path atomically with mode 0600, creating its folder as 0700.
func writeFile(path string, lines []string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var buf bytes.Buffer
	for _, l := range lines {
		buf.WriteString(l)
		buf.WriteByte('\n')
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".sshpair-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ---- host: authorized_keys ----

// Entry is one key sshpair added to authorized_keys.
type Entry struct {
	Name        string
	Date        string
	Type        string
	Fingerprint string
}

func tagOf(comment string) (name, date string, ok bool) {
	rest, ok := strings.CutPrefix(comment, "sshpair:")
	if !ok {
		return "", "", false
	}
	name, date, _ = strings.Cut(rest, " ")
	return name, date, true
}

// AddAuthorizedKey appends pub, tagged with name, unless the same key is
// already there (under any comment). Options are never written: the line is
// built from the key alone.
func AddAuthorizedKey(path string, pub ssh.PublicKey, name string, now time.Time) (added bool, err error) {
	lines, err := readLines(path)
	if err != nil {
		return false, err
	}
	want := pub.Marshal()
	for _, l := range lines {
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l))
		if err == nil && bytes.Equal(k.Marshal(), want) {
			return false, nil
		}
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " sshpair:" + CleanName(name) + " " + now.Format("2006-01-02")
	return true, writeFile(path, append(lines, line))
}

// ListAuthorized returns the keys sshpair added.
func ListAuthorized(path string) ([]Entry, error) {
	lines, err := readLines(path)
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, l := range lines {
		k, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(l))
		if err != nil {
			continue
		}
		if name, date, ok := tagOf(comment); ok {
			out = append(out, Entry{Name: name, Date: date, Type: k.Type(), Fingerprint: ssh.FingerprintSHA256(k)})
		}
	}
	return out, nil
}

// Revoke removes the keys sshpair added for name and returns how many.
func Revoke(path, name string) (int, error) {
	lines, err := readLines(path)
	if err != nil {
		return 0, err
	}
	name = CleanName(name)
	var keep []string
	n := 0
	for _, l := range lines {
		if _, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(l)); err == nil {
			if got, _, ok := tagOf(comment); ok && got == name {
				n++
				continue
			}
		}
		keep = append(keep, l)
	}
	if n == 0 {
		return 0, nil
	}
	return n, writeFile(path, keep)
}

// HostKeys reads this machine's SSH server public keys, best first.
func HostKeys() []string {
	dir := "/etc/ssh"
	if runtime.GOOS == "windows" {
		dir = filepath.Join(os.Getenv("ProgramData"), "ssh")
	}
	var out []string
	for _, t := range []string{"ed25519", "ecdsa", "rsa"} {
		b, err := os.ReadFile(filepath.Join(dir, "ssh_host_"+t+"_key.pub"))
		if err != nil {
			continue
		}
		if k, _, _, _, err := ssh.ParseAuthorizedKey(b); err == nil {
			out = append(out, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))))
		}
	}
	return out
}

// ---- joiner: key, known_hosts, ssh_config ----

// KnownHostsAlias is the HostKeyAlias sshpair uses for alias, so its entry
// never clashes with whatever else known_hosts says about the same machine.
func KnownHostsAlias(alias string) string { return "sshpair-" + alias }

// SetKnownHosts replaces sshpair's entries for alias with hostKeys.
func SetKnownHosts(path, alias string, hostKeys []string) error {
	if len(hostKeys) == 0 {
		return errors.New("the host sent no SSH host keys (is Remote Login on?)")
	}
	pattern := KnownHostsAlias(alias)
	lines, err := readLines(path)
	if err != nil {
		return err
	}
	keep := dropKnown(lines, pattern)
	for _, hk := range hostKeys {
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hk))
		if err != nil {
			return fmt.Errorf("bad host key from host: %w", err)
		}
		keep = append(keep, pattern+" "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))))
	}
	return writeFile(path, keep)
}

// RemoveKnownHosts drops sshpair's entries for alias.
func RemoveKnownHosts(path, alias string) error {
	lines, err := readLines(path)
	if err != nil || lines == nil {
		return err
	}
	keep := dropKnown(lines, KnownHostsAlias(alias))
	if len(keep) == len(lines) {
		return nil
	}
	return writeFile(path, keep)
}

func dropKnown(lines []string, pattern string) []string {
	var keep []string
	for _, l := range lines {
		if f := strings.Fields(l); len(f) > 0 && f[0] == pattern {
			continue
		}
		keep = append(keep, l)
	}
	return keep
}

// HostBlock is the ssh_config entry sshpair writes.
type HostBlock struct {
	Alias, HostName, User, IdentityFile string
}

func begin(alias string) string { return "# >>> sshpair " + alias + " >>>" }
func end(alias string) string   { return "# <<< sshpair " + alias + " <<<" }

func (h HostBlock) lines() []string {
	return []string{
		begin(h.Alias),
		"Host " + h.Alias,
		"  HostName " + h.HostName,
		"  User " + h.User,
		"  IdentityFile " + h.IdentityFile,
		"  IdentitiesOnly yes",
		"  HostKeyAlias " + KnownHostsAlias(h.Alias),
		"  StrictHostKeyChecking yes",
		"  ServerAliveInterval 30",
		end(h.Alias),
	}
}

// cut returns lines without alias's block, and where the block started (-1: none).
func cut(lines []string, alias string) ([]string, int) {
	b, e := -1, -1
	for i, l := range lines {
		switch strings.TrimSpace(l) {
		case begin(alias):
			if b < 0 {
				b = i
			}
		case end(alias):
			if b >= 0 && e < 0 {
				e = i
			}
		}
	}
	if b < 0 || e < 0 {
		return lines, -1
	}
	out := append(append([]string{}, lines[:b]...), lines[e+1:]...)
	return out, b
}

// SetConfigBlock writes h into ssh_config, replacing its earlier block in
// place, or at the top (ssh takes the first value it finds, so a later
// "Host *" can't override it).
func SetConfigBlock(path string, h HostBlock) error {
	lines, err := readLines(path)
	if err != nil {
		return err
	}
	rest, at := cut(lines, h.Alias)
	block := h.lines()
	var out []string
	if at < 0 {
		out = append(block, "")
		out = append(out, rest...)
	} else {
		out = append(append(append([]string{}, rest[:at]...), block...), rest[at:]...)
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return writeFile(path, out)
}

// RemoveConfigBlock drops alias's block; it reports whether there was one.
func RemoveConfigBlock(path, alias string) (bool, error) {
	lines, err := readLines(path)
	if err != nil {
		return false, err
	}
	rest, at := cut(lines, alias)
	if at < 0 {
		return false, nil
	}
	if at < len(rest) && rest[at] == "" {
		rest = append(rest[:at], rest[at+1:]...)
	}
	return true, writeFile(path, rest)
}

// EnsureKey makes ~/.ssh/sshpair_ed25519 (no passphrase: hc can't answer
// prompts) unless it exists, and returns its public line and private path.
func EnsureKey(dir, comment string) (pub, keyPath string, err error) {
	keyPath = filepath.Join(dir, KeyName)
	if _, err := os.Stat(keyPath); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", "", err
		}
		kg, err := exec.LookPath("ssh-keygen")
		if err != nil {
			return "", "", errors.New("ssh-keygen not found: install the OpenSSH client (Fedora: sudo dnf install openssh-clients; Windows: Settings > System > Optional features > OpenSSH Client)")
		}
		out, err := exec.Command(kg, "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", keyPath).CombinedOutput()
		if err != nil {
			return "", "", fmt.Errorf("ssh-keygen: %v: %s", err, out)
		}
	}
	b, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		return "", "", err
	}
	if _, _, _, _, err := ssh.ParseAuthorizedKey(b); err != nil {
		return "", "", fmt.Errorf("%s.pub: %w", keyPath, err)
	}
	return strings.TrimSpace(string(b)), keyPath, nil
}
