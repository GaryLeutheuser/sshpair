// Package wire is sshpair's connection: TLS 1.3 with throwaway certificates
// on both sides (the pairing code binds them, see package pake), carrying one
// JSON message per line.
package wire

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"
)

// Version is the protocol version both sides send in hello.
const Version = 1

const maxLine = 64 << 10

// HostInfo is what the host gives a paired joiner so it can SSH in without prompts.
type HostInfo struct {
	User     string   `json:"user"`
	Hostname string   `json:"hostname"` // e.g. my-mac.local
	Alias    string   `json:"alias"`    // suggested ssh alias, e.g. mac
	Addrs    []string `json:"addrs"`    // LAN IPs
	HostKeys []string `json:"host_keys"`
}

// Msg is every message; T says which fields matter.
//
//	hello  both ways: Name, OS, Alias (host), V
//	error  host → joiner: Text, then the host hangs up
//	pake   host → joiner: A;  joiner → host: B, MAC
//	bad    host → joiner: the code was wrong; the joiner shows a new one
//	ok     host → joiner: MAC (host's proof)
//	key    joiner → host: Pub (authorized_keys format)
//	info   host → joiner: Info
type Msg struct {
	T     string    `json:"t"`
	V     int       `json:"v,omitempty"`
	Name  string    `json:"name,omitempty"`
	OS    string    `json:"os,omitempty"`
	Alias string    `json:"alias,omitempty"`
	Text  string    `json:"text,omitempty"`
	A     []byte    `json:"a,omitempty"`
	B     []byte    `json:"b,omitempty"`
	MAC   []byte    `json:"mac,omitempty"`
	Pub   string    `json:"pub,omitempty"`
	Info  *HostInfo `json:"info,omitempty"`
}

// Fingerprint is the hex SHA-256 of a DER certificate.
func Fingerprint(der []byte) string {
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:])
}

// NewCert makes a throwaway Ed25519 certificate and its fingerprint.
func NewCert() (tls.Certificate, string, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, Fingerprint(der), nil
}

// ServerConfig asks every client for a certificate; trust comes from pake, not a CA.
func ServerConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13}
}

// ClientConfig skips CA checks; the peer's fingerprint is bound by pake instead.
func ClientConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{cert}, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}
}

// Conn is a handshaken TLS connection with a background line reader.
type Conn struct {
	c      *tls.Conn
	PeerFP string
	Remote string
	msgs   chan Msg
	Dead   chan struct{} // closed when the peer hangs up or sends garbage
	err    error
}

// Handshake finishes TLS on c and starts reading messages.
func Handshake(c *tls.Conn, timeout time.Duration) (*Conn, error) {
	c.SetDeadline(time.Now().Add(timeout))
	if err := c.Handshake(); err != nil {
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	certs := c.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		c.Close()
		return nil, errors.New("peer sent no certificate")
	}
	w := &Conn{c: c, PeerFP: Fingerprint(certs[0].Raw), Remote: c.RemoteAddr().String(), msgs: make(chan Msg, 4), Dead: make(chan struct{})}
	go w.read()
	return w, nil
}

func (w *Conn) read() {
	defer close(w.Dead)
	sc := bufio.NewScanner(w.c)
	sc.Buffer(make([]byte, 4096), maxLine)
	for sc.Scan() {
		var m Msg
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			w.err = fmt.Errorf("bad message: %w", err)
			return
		}
		w.msgs <- m
	}
	w.err = sc.Err()
}

// Send writes one message.
func (w *Conn) Send(m Msg) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	w.c.SetWriteDeadline(time.Now().Add(15 * time.Second))
	_, err = w.c.Write(append(b, '\n'))
	return err
}

// ErrTimeout is returned by Recv when nothing arrives in time.
var ErrTimeout = errors.New("timed out waiting for the other computer")

// ErrClosed is returned by Recv once the peer is gone.
var ErrClosed = errors.New("the other computer hung up")

// Recv waits up to timeout for the next message.
func (w *Conn) Recv(timeout time.Duration) (Msg, error) {
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case m := <-w.msgs:
		return m, nil
	case <-w.Dead:
		select {
		case m := <-w.msgs:
			return m, nil
		default:
		}
		if w.err != nil {
			return Msg{}, w.err
		}
		return Msg{}, ErrClosed
	case <-t.C:
		return Msg{}, ErrTimeout
	}
}

// Messages exposes the incoming channel for select loops.
func (w *Conn) Messages() <-chan Msg { return w.msgs }

// Close hangs up.
func (w *Conn) Close() error { return w.c.Close() }

// RemoteIP is the peer's IP without the port.
func (w *Conn) RemoteIP() string {
	h, _, err := net.SplitHostPort(w.Remote)
	if err != nil {
		return w.Remote
	}
	return h
}
