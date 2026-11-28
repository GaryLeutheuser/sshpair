// Package pake is the 6-digit-code handshake (adapted from peek's pairing).
//
// The joiner (the computer that wants SSH access) shows a code; the person
// enters it on the host. Both run CPace, a password-authenticated key
// exchange, with that code, bound to both TLS certificate fingerprints. If the
// codes match and nobody is in the middle, both derive the same key and prove
// it with MACs. An attacker gets one online guess (one in a million) per code,
// and an eavesdropper learns nothing usable.
//
// Roles: the host is the CPace initiator (it starts once the code is typed);
// the joiner responds. Each code is spent by one response, whatever happens.
package pake

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"filippo.io/cpace"
)

const (
	// CodeTTL is how long a shown code stays valid before the joiner shows a new one.
	CodeTTL = 2 * time.Minute
	// MaxFailures is how many wrong codes either side accepts per run.
	MaxFailures = 3
)

var ErrBadCode = errors.New("wrong code (or someone is interfering)")

// NewCode returns a uniformly random 6-digit code.
func NewCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

// Normalize strips the spaces and dashes people type between digit groups.
func Normalize(code string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' || r == '\t' {
			return -1
		}
		return r
	}, strings.TrimSpace(code))
}

// Valid reports whether code is six digits.
func Valid(code string) bool {
	if len(code) != 6 {
		return false
	}
	for _, r := range code {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func contextInfo(hostFP, joinerFP string) *cpace.ContextInfo {
	return cpace.NewContextInfo("host:"+hostFP, "joiner:"+joinerFP, []byte("sshpair-v1"))
}

func macs(key []byte) (hostMAC, joinerMAC []byte) {
	h, err := hkdf.Expand(sha256.New, key, "sshpair host confirm", 32)
	if err != nil {
		panic(err)
	}
	j, err := hkdf.Expand(sha256.New, key, "sshpair joiner confirm", 32)
	if err != nil {
		panic(err)
	}
	return h, j
}

// Initiator is the host's half of one attempt.
type Initiator struct{ st *cpace.State }

// Start begins an attempt with the code the person typed on the host.
func Start(code, hostFP, joinerFP string) (msgA []byte, i *Initiator, err error) {
	msgA, st, err := cpace.Start(code, contextInfo(hostFP, joinerFP))
	if err != nil {
		return nil, nil, err
	}
	return msgA, &Initiator{st: st}, nil
}

// Finish checks the joiner's proof and returns the host's proof to send back.
func (i *Initiator) Finish(msgB, joinerMAC []byte) (hostMAC []byte, err error) {
	key, err := i.st.Finish(msgB)
	if err != nil {
		return nil, ErrBadCode
	}
	hm, wantJ := macs(key)
	if !hmac.Equal(wantJ, joinerMAC) {
		return nil, ErrBadCode
	}
	return hm, nil
}

// Respond answers the host's message with the code this joiner is showing.
// verify checks the host's proof that arrives afterwards.
func Respond(code, hostFP, joinerFP string, msgA []byte) (msgB, joinerMAC []byte, verify func(hostMAC []byte) error, err error) {
	msgB, key, err := cpace.Exchange(code, contextInfo(hostFP, joinerFP), msgA)
	if err != nil {
		return nil, nil, nil, err
	}
	wantH, jm := macs(key)
	verify = func(hostMAC []byte) error {
		if !hmac.Equal(wantH, hostMAC) {
			return ErrBadCode
		}
		return nil
	}
	return msgB, jm, verify, nil
}
