# sshpair

Passwordless SSH between your computers on the same network, set up with a 6-digit code. No passwords to type, no "trust this host?" prompt, and no copying keys around by hand.

Built so a Herdr window on Fedora or Windows can run `hc machine add mac`, which needs `ssh mac` to work with **no prompts at all**.

- One binary for macOS, Linux and Windows.
- The computer you SSH **from** shows a code. You enter it on the computer you SSH **into**.
- Every change goes into OpenSSH's own files, tagged so it can be listed and undone.

## Install

Download from the [latest release](https://github.com/GaryLeutheuser/sshpair/releases/latest):

```sh
# Fedora / Linux (x64)
mkdir -p ~/.local/bin && curl -fL -o ~/.local/bin/sshpair https://github.com/GaryLeutheuser/sshpair/releases/latest/download/sshpair-linux-amd64 && chmod +x ~/.local/bin/sshpair

# macOS (Apple Silicon)
mkdir -p ~/.local/bin && curl -fL -o ~/.local/bin/sshpair https://github.com/GaryLeutheuser/sshpair/releases/latest/download/sshpair-macos-arm64 && chmod +x ~/.local/bin/sshpair
```
```powershell
# Windows (x64), in PowerShell
New-Item -ItemType Directory -Force "$HOME\bin" | Out-Null
Invoke-WebRequest -OutFile "$HOME\bin\sshpair.exe" https://github.com/GaryLeutheuser/sshpair/releases/latest/download/sshpair-windows-amd64.exe
& "$HOME\bin\sshpair.exe" version
```
Checksums are in `SHA256SUMS` on the release.

## Quick start

**1. On the computer you want to SSH into (e.g. your Mac):**
```sh
sshpair host
```
This needs Remote Login turned on (System Settings → General → Sharing). It waits up to 10 minutes for one computer, then stops.

**2. On the computer you SSH from (e.g. Fedora or Windows):**
```sh
sshpair join            # or: sshpair join -addr 192.168.1.20
```
It shows a large code.

**3. Back on the host,** type that code at the `sshpair host` prompt, or run:
```sh
sshpair accept 123 456
```

That's it. On the joining computer, `ssh mac` now works. Add `-herdr` to `join` to run `hc machine add mac` right after.

## Letting an agent enter the code

`sshpair accept` exists so the middle step doesn't need you at the keyboard. If you use [peek](https://github.com/GaryLeutheuser/peek) to let Claude on the Mac see your other screens, ask:

> "Read the sshpair code on my Fedora screen and accept it."

Claude reads the code with `look_at_screen` and runs `sshpair accept <code>`. peek itself is unchanged and still only reads the screen. sshpair just prints its code large enough to read.

## What it writes

| Where | What | Undo |
|---|---|---|
| Host: `~/.ssh/authorized_keys` | the joiner's public key, tagged `sshpair:<name> <date>`, without any key options | `sshpair revoke <name>` (`sshpair ls` lists names) |
| Joiner: `~/.ssh/sshpair_ed25519` | its own key, no passphrase; existing `id_*` keys are left alone | delete the file |
| Joiner: `~/.ssh/known_hosts` | the host's SSH host keys, stored under `sshpair-<alias>` | `sshpair forget <alias>` |
| Joiner: `~/.ssh/config` | a `Host <alias>` block (HostName, User, IdentityFile, `HostKeyAlias`, `StrictHostKeyChecking yes`) placed at the top, between `# >>> sshpair <alias> >>>` markers | `sshpair forget <alias>` |

On Windows `~/.ssh` is `%USERPROFILE%\.ssh`, which is where the built-in OpenSSH looks.

After pairing, `join` tests `ssh -o BatchMode=yes <alias>`. If the host's `.local` name doesn't resolve (this happens on some Windows networks), it switches `HostName` to the IP it reached the host on. In that case, give the host a fixed address on your router.

## Commands

```
sshpair host [-alias mac] [-port 47822] [-timeout 10m]
sshpair accept <code>
sshpair ls
sshpair revoke <name>
sshpair join [host] [-addr ip[:port]] [-name fedora] [-as mac] [-herdr] [-no-verify]
sshpair forget <alias>
sshpair version
```
`-alias` defaults to `mac` on macOS and to the short hostname elsewhere. `-name` defaults to the joiner's hostname; dual-boot PCs can pass `-name fedora` or `-name windows`. `SSHPAIR_HOME` moves the host's control socket.

## Per-OS notes

| OS | Notes |
|---|---|
| **macOS (host)** | Turn on Remote Login. Allow incoming connections if the firewall asks. Binaries are unsigned: `xattr -d com.apple.quarantine sshpair` if Gatekeeper blocks it. |
| **Fedora (joiner)** | Needs `openssh-clients` (installed by default). Joining only makes outgoing connections, so no firewall change is needed. Discovery uses mDNS; if it finds nothing, use `-addr`. |
| **Windows (joiner)** | Needs the OpenSSH Client (Settings → System → Optional features; on by default in Windows 10 and 11). Expect SmartScreen to warn about the unsigned exe. |
| **Linux/Windows as host** | They work as hosts with an SSH server running. A Windows host's admin accounts read `C:\ProgramData\ssh\administrators_authorized_keys`, which sshpair doesn't write. |

## Security model

- **Pairing:** CPace (a password-authenticated key exchange, adapted from peek) keyed by the 6-digit code and bound to both sides' TLS certificate fingerprints, with confirmation MACs in both directions. Nothing is sent until both sides have proved they know the code.
- **Guessing:** each code allows one attempt, then the joiner shows a new one. Codes expire after 2 minutes. Either side quits after 3 wrong codes, and the host lets a new joiner in at most once every 3 seconds. A fake host gets a one-in-a-million guess per code. A fake joiner gets nothing, because the code is only ever entered on the host.
- **Transport:** TLS 1.3. Both certificates are throwaway and made fresh each run; trust comes from the code, not from stored state.
- **What's exchanged:** the joiner sends its public key. The host sends its username, its `.local` name, its LAN IPs and its SSH host public keys. No private keys or passwords are sent.
- **Host lifetime:** `sshpair host` listens only while it runs and stops after one pairing or at the timeout. `sshpair accept` talks to it over a Unix socket that only you can open (mode 0600, in a 0700 folder). Anyone who can open that socket could already edit your `authorized_keys`, so the socket grants nothing new.
- **Scope:** LAN only. There's no relay, cloud or account.

## Development

```sh
make test   # unit tests plus full host/join pairings over loopback (right code, wrong code, lockout)
make build  # bin/sshpair
make dist   # cross-compile all platforms into dist/ (CGO_ENABLED=0)
```

---

Copyright © 2026 Gary Leutheuser. All rights reserved.
