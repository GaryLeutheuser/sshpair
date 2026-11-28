// Command sshpair sets up passwordless SSH from one computer to another on
// the same network, with a 6-digit code instead of passwords and
// "trust this host?" prompts.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/GaryLeutheuser/sshpair/internal/bigtext"
	"github.com/GaryLeutheuser/sshpair/internal/discover"
	"github.com/GaryLeutheuser/sshpair/internal/session"
	"github.com/GaryLeutheuser/sshpair/internal/sshfiles"
	"github.com/GaryLeutheuser/sshpair/internal/wire"
)

var version = "dev"

const defaultPort = 47822

const usage = `sshpair: passwordless SSH between your computers on the same network.

On the computer you want to SSH INTO (e.g. your Mac):
  sshpair host [-alias mac] [-port 47822] [-timeout 10m]
      wait for one computer to pair, then stop
  sshpair accept <code>      enter the code a joining computer shows
                             (same as typing it at the host prompt)
  sshpair ls                 keys sshpair added to authorized_keys
  sshpair revoke <name>      remove one

On the computer you SSH FROM (e.g. Fedora, Windows):
  sshpair join [host] [-addr ip[:port]] [-name fedora] [-as mac] [-herdr] [-no-verify]
      show a code, and once the host enters it, set up ~/.ssh so
      "ssh <alias>" works with no prompts. -herdr then runs
      "hc machine add <alias>".
  sshpair forget <alias>     remove what join wrote for that alias

  sshpair version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "host":
		err = cmdHost(args)
	case "accept":
		err = cmdAccept(args)
	case "join":
		err = cmdJoin(args)
	case "ls":
		err = cmdLs()
	case "revoke":
		err = cmdRevoke(args)
	case "forget":
		err = cmdForget(args)
	case "version", "-V", "--version":
		fmt.Println("sshpair", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sshpair:", err)
		os.Exit(1)
	}
}

// ---- host ----

func home() string {
	if h := os.Getenv("SSHPAIR_HOME"); h != "" {
		return h
	}
	d, err := os.UserConfigDir()
	if err != nil {
		d = os.TempDir()
	}
	return filepath.Join(d, "sshpair")
}

func controlPath() string { return filepath.Join(home(), "host.sock") }

func shortHostname() string {
	if runtime.GOOS == "darwin" {
		if out, err := exec.Command("scutil", "--get", "LocalHostName").Output(); err == nil {
			if s := strings.TrimSpace(string(out)); s != "" {
				return s
			}
		}
	}
	h, _ := os.Hostname()
	h, _, _ = strings.Cut(h, ".")
	return h
}

func username() string {
	u, err := user.Current()
	if err != nil {
		return os.Getenv("USER")
	}
	name := u.Username
	if i := strings.LastIndex(name, `\`); i >= 0 { // DOMAIN\user on Windows
		name = name[i+1:]
	}
	return name
}

func lanAddrs() []string {
	var out []string
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsPrivate() {
				out = append(out, n.IP.String())
			}
		}
	}
	return out
}

func cmdHost(args []string) error {
	fs := flag.NewFlagSet("host", flag.ExitOnError)
	defAlias := sshfiles.CleanName(shortHostname())
	if runtime.GOOS == "darwin" {
		defAlias = "mac"
	}
	alias := fs.String("alias", defAlias, "name joiners will use: ssh <alias>")
	port := fs.Int("port", defaultPort, "port to wait on")
	timeout := fs.Duration("timeout", 10*time.Minute, "give up after this long")
	fs.Parse(args)

	if c, err := net.DialTimeout("tcp", "127.0.0.1:22", 2*time.Second); err != nil {
		return errors.New(remoteLoginHelp())
	} else {
		c.Close()
	}
	keys := sshfiles.HostKeys()
	if len(keys) == 0 {
		return errors.New("can't read this computer's SSH host keys (/etc/ssh/ssh_host_*_key.pub)")
	}
	sshDir, err := sshfiles.Dir()
	if err != nil {
		return err
	}
	name := shortHostname()
	info := wire.HostInfo{
		User:     username(),
		Hostname: name + ".local",
		Alias:    sshfiles.CleanName(*alias),
		Addrs:    lanAddrs(),
		HostKeys: keys,
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	ctx, cancelT := context.WithTimeout(ctx, *timeout)
	defer cancelT()

	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", *port))
	if err != nil {
		return fmt.Errorf("can't wait on port %d: %w", *port, err)
	}
	adv, err := discover.Advertise(name, info.Alias, *port)
	if err != nil {
		fmt.Fprintln(os.Stderr, "warning: can't announce on the network (joiners will need -addr):", err)
	} else {
		defer adv.Shutdown()
	}

	codes := make(chan session.CodeReq)
	ctl, err := listenControl(ctx, codes)
	if err != nil {
		return err
	}
	defer ctl()

	fmt.Printf("Waiting for a computer to pair with %s (%s), for %s.\n", name, strings.Join(info.Addrs, ", "), timeout.Round(time.Minute))
	fmt.Printf("On it, run:  sshpair join      (or: sshpair join -addr %s)\n", firstOr(info.Addrs, "<this ip>"))
	if runtime.GOOS == "darwin" {
		fmt.Println("If macOS asks whether sshpair may accept incoming connections, allow it.")
	}

	interactive := false
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		interactive = true
		go readCodes(ctx, codes)
	}

	authKeys := filepath.Join(sshDir, "authorized_keys")
	joined, err := session.Host(ctx, ln, session.HostConfig{
		Name:  name,
		Info:  info,
		Codes: codes,
		Waiting: func(jname, jos, ip string) {
			fmt.Printf("\n%s (%s, %s) is showing a code.\n", jname, jos, ip)
			if interactive {
				fmt.Print("Type it here (or run `sshpair accept <code>`): ")
			} else {
				fmt.Println("Enter it with: sshpair accept <code>")
			}
		},
		Left: func(jname string) { fmt.Printf("\n%s stopped before pairing. Still waiting.\n", jname) },
		AddKey: func(pub ssh.PublicKey, jname string) error {
			added, err := sshfiles.AddAuthorizedKey(authKeys, pub, jname, time.Now())
			if err == nil && !added {
				fmt.Printf("\n%s's key was already in %s.\n", jname, authKeys)
			}
			return err
		},
	})
	switch {
	case err == nil:
		fmt.Printf("\nPaired %s. It can now run `ssh %s`. Undo with: sshpair revoke %s\n", joined, info.Alias, joined)
		return nil
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("no computer paired in time")
	case errors.Is(err, context.Canceled):
		fmt.Println("\nStopped.")
		return nil
	default:
		return err
	}
}

func remoteLoginHelp() string {
	switch runtime.GOOS {
	case "darwin":
		return "Remote Login is off. Turn it on in System Settings > General > Sharing > Remote Login (only for your user), then run this again."
	case "windows":
		return "the OpenSSH server isn't running. Install it in Settings > System > Optional features > OpenSSH Server, start the sshd service, then run this again."
	default:
		return "no SSH server is listening on port 22. Fedora: sudo dnf install openssh-server && sudo systemctl enable --now sshd"
	}
}

func firstOr(s []string, def string) string {
	if len(s) > 0 {
		return s[0]
	}
	return def
}

func readCodes(ctx context.Context, codes chan<- session.CodeReq) {
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		reply := make(chan session.Result, 1)
		select {
		case codes <- session.CodeReq{Code: line, Reply: reply}:
		case <-ctx.Done():
			return
		}
		res := <-reply
		if res.Err != nil {
			fmt.Println(res.Err)
			if !errors.Is(res.Err, session.ErrLocked) {
				fmt.Print("Code: ")
			}
		}
	}
}

type ctlReply struct {
	OK   bool   `json:"ok"`
	Text string `json:"text"`
}

// listenControl lets `sshpair accept` enter codes into this host run. Only
// this user can open the socket; anyone who can already writes
// authorized_keys directly, so it grants nothing new.
func listenControl(ctx context.Context, codes chan<- session.CodeReq) (func(), error) {
	p := controlPath()
	if len(p) > 100 { // sun_path is 104 bytes on macOS, 108 on Linux
		return nil, fmt.Errorf("control socket path is too long (%d chars): set SSHPAIR_HOME to a shorter folder", len(p))
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, err
	}
	if c, err := net.DialTimeout("unix", p, time.Second); err == nil {
		c.Close()
		return nil, errors.New("another `sshpair host` is already running")
	}
	os.Remove(p)
	ln, err := net.Listen("unix", p)
	if err != nil {
		return nil, fmt.Errorf("control socket: %w", err)
	}
	os.Chmod(p, 0o600)
	var inflight sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			inflight.Add(1)
			go func() {
				defer inflight.Done()
				defer c.Close()
				c.SetDeadline(time.Now().Add(time.Minute))
				line, err := bufio.NewReader(c).ReadString('\n')
				if err != nil && line == "" {
					return
				}
				reply := make(chan session.Result, 1)
				select {
				case codes <- session.CodeReq{Code: strings.TrimSpace(line), Reply: reply}:
				case <-ctx.Done():
					return
				}
				res := <-reply
				out := ctlReply{OK: res.Err == nil, Text: "paired " + res.Joiner}
				if res.Err != nil {
					out.Text = res.Err.Error()
				}
				json.NewEncoder(c).Encode(out)
			}()
		}
	}()
	return func() {
		ln.Close()
		// Let a just-answered `sshpair accept` get its reply before we exit.
		done := make(chan struct{})
		go func() { inflight.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		os.Remove(p)
	}, nil
}

func cmdAccept(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: sshpair accept <code>")
	}
	c, err := net.DialTimeout("unix", controlPath(), 2*time.Second)
	if err != nil {
		return errors.New("no `sshpair host` is running on this computer")
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Minute))
	fmt.Fprintln(c, strings.Join(args, ""))
	var r ctlReply
	if err := json.NewDecoder(c).Decode(&r); err != nil {
		return fmt.Errorf("no answer from `sshpair host`: %w", err)
	}
	if !r.OK {
		return errors.New(r.Text)
	}
	fmt.Println(r.Text)
	return nil
}

func cmdLs() error {
	dir, err := sshfiles.Dir()
	if err != nil {
		return err
	}
	es, err := sshfiles.ListAuthorized(filepath.Join(dir, "authorized_keys"))
	if err != nil {
		return err
	}
	if len(es) == 0 {
		fmt.Println("No keys added by sshpair.")
		return nil
	}
	sort.Slice(es, func(i, j int) bool { return es[i].Name < es[j].Name })
	for _, e := range es {
		fmt.Printf("%-20s %s  %s %s\n", e.Name, e.Date, e.Type, e.Fingerprint)
	}
	return nil
}

func cmdRevoke(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: sshpair revoke <name>   (names: sshpair ls)")
	}
	dir, err := sshfiles.Dir()
	if err != nil {
		return err
	}
	n, err := sshfiles.Revoke(filepath.Join(dir, "authorized_keys"), args[0])
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("no sshpair key named %q (see sshpair ls)", args[0])
	}
	fmt.Printf("Removed %s's key. It can no longer SSH in.\n", sshfiles.CleanName(args[0]))
	return nil
}

// ---- join ----

func cmdJoin(args []string) error {
	fs := flag.NewFlagSet("join", flag.ExitOnError)
	addr := fs.String("addr", "", "host address, ip[:port], when it isn't found on the network")
	name := fs.String("name", sshfiles.CleanName(shortHostname()), "what the host calls this computer")
	as := fs.String("as", "", "ssh alias to set up (default: what the host suggests, e.g. mac)")
	herdr := fs.Bool("herdr", false, "then run `hc machine add <alias>`")
	noVerify := fs.Bool("no-verify", false, "don't test the SSH login afterwards")
	// Allow `sshpair join mac -herdr` as well as flags first.
	var pick string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		pick, args = args[0], args[1:]
	}
	fs.Parse(args)
	if pick == "" {
		pick = fs.Arg(0)
	}

	sshDir, err := sshfiles.Dir()
	if err != nil {
		return err
	}
	pub, keyPath, err := sshfiles.EnsureKey(sshDir, "sshpair-"+*name)
	if err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	target := *addr
	if target != "" {
		if _, _, err := net.SplitHostPort(target); err != nil {
			target = net.JoinHostPort(target, strconv.Itoa(defaultPort))
		}
	} else {
		target, err = findHost(ctx, pick)
		if err != nil {
			return err
		}
	}

	j, err := session.Join(ctx, target, session.JoinConfig{
		Name: *name, OS: runtime.GOOS, Pub: pub,
		ShowCode: func(code, host string, try int) {
			fmt.Printf("\nPairing %s with %s. Enter this code on %s:\n\n", *name, host, host)
			fmt.Print(bigtext.Render(code[:3] + " " + code[3:]))
			fmt.Printf("\n    sshpair code: %s %s\n\n", code[:3], code[3:])
			fmt.Printf("Type it at the `sshpair host` prompt there, or run `sshpair accept %s %s` there.\n", code[:3], code[3:])
			fmt.Println("Waiting...")
		},
		Wrong: func(left int) {
			fmt.Printf("\nThe host entered a wrong code. New code below (%d tries left).\n", left)
		},
	})
	if err != nil {
		return err
	}

	alias := sshfiles.CleanName(firstNonEmpty(*as, j.Info.Alias, "mac"))
	if err := sshfiles.SetKnownHosts(filepath.Join(sshDir, "known_hosts"), alias, j.Info.HostKeys); err != nil {
		return err
	}
	block := sshfiles.HostBlock{Alias: alias, HostName: j.Info.Hostname, User: j.Info.User, IdentityFile: "~/.ssh/" + sshfiles.KeyName}
	cfgPath := filepath.Join(sshDir, "config")
	if err := sshfiles.SetConfigBlock(cfgPath, block); err != nil {
		return err
	}
	fmt.Printf("\nPaired with %s. Wrote: %s, %s (Host %s), %s\n", j.HostName, keyPath, cfgPath, alias, filepath.Join(sshDir, "known_hosts"))

	if !*noVerify {
		hc, err := verify(alias)
		if err != nil && j.IP != "" {
			fmt.Printf("%s didn't resolve or answer (%v); trying %s instead.\n", block.HostName, err, j.IP)
			block.HostName = j.IP
			if err := sshfiles.SetConfigBlock(cfgPath, block); err != nil {
				return err
			}
			hc, err = verify(alias)
			if err == nil {
				fmt.Printf("Using the address %s. If the host's address changes, give it a fixed one (DHCP reservation) or run join again.\n", j.IP)
			}
		}
		if err != nil {
			return fmt.Errorf("pairing worked, but `ssh %s` failed: %v", alias, err)
		}
		fmt.Printf("Checked: `ssh %s` logs in with no prompts.\n", alias)
		if hc == "" {
			fmt.Printf("Note: Herdr's hc isn't on %s's PATH for SSH logins, so `hc machine add` will offer to install one.\n", alias)
		}
	}

	if *herdr {
		return herdrAdd(alias)
	}
	fmt.Printf("Next, for Herdr: hc machine add %s\n", alias)
	return nil
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

func findHost(ctx context.Context, pick string) (string, error) {
	fmt.Println("Looking for `sshpair host` on the network...")
	var hosts []discover.Host
	for i := 0; i < 3 && len(hosts) == 0; i++ {
		hs, err := discover.Browse(ctx, 3*time.Second)
		if err != nil {
			return "", fmt.Errorf("network discovery failed (%v); use -addr <ip>", err)
		}
		for _, h := range hs {
			if pick == "" || strings.EqualFold(h.Name, pick) || strings.EqualFold(h.Alias, pick) {
				hosts = append(hosts, h)
			}
		}
	}
	switch len(hosts) {
	case 0:
		return "", errors.New("no host found. Run `sshpair host` on the computer you want to SSH into, or pass -addr <its ip>")
	case 1:
		fmt.Printf("Found %s at %s.\n", hosts[0].Name, hosts[0].Addr)
		return hosts[0].Addr, nil
	default:
		var names []string
		for _, h := range hosts {
			names = append(names, fmt.Sprintf("%s (%s)", h.Name, h.Addr))
		}
		return "", fmt.Errorf("several hosts are waiting: %s. Pick one: sshpair join <name>", strings.Join(names, ", "))
	}
}

// verify logs in with no prompts allowed and reports where hc is, if anywhere.
func verify(alias string) (hcPath string, err error) {
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		return "", errors.New("ssh not found")
	}
	cmd := exec.Command(sshBin, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", alias, "command -v hc || true")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func herdrAdd(alias string) error {
	hc, err := exec.LookPath("hc")
	if err != nil {
		h, _ := os.UserHomeDir()
		cand := filepath.Join(h, ".local", "bin", "hc")
		if _, statErr := os.Stat(cand); statErr != nil {
			return fmt.Errorf("Herdr's hc isn't on PATH; install Herdr, then run: hc machine add %s", alias)
		}
		hc = cand
	}
	fmt.Printf("Running: hc machine add %s\n", alias)
	cmd := exec.Command(hc, "machine", "add", alias)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func cmdForget(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: sshpair forget <alias>")
	}
	alias := sshfiles.CleanName(args[0])
	dir, err := sshfiles.Dir()
	if err != nil {
		return err
	}
	had, err := sshfiles.RemoveConfigBlock(filepath.Join(dir, "config"), alias)
	if err != nil {
		return err
	}
	if err := sshfiles.RemoveKnownHosts(filepath.Join(dir, "known_hosts"), alias); err != nil {
		return err
	}
	if !had {
		return fmt.Errorf("no sshpair entry for %q in %s", alias, filepath.Join(dir, "config"))
	}
	fmt.Printf("Removed Host %s. The key %s stays (other hosts may use it); revoke it on the host with `sshpair revoke`.\n", alias, filepath.Join(dir, sshfiles.KeyName))
	return nil
}
