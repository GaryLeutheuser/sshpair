// Package discover finds waiting sshpair hosts on the LAN via mDNS/Bonjour
// (the same approach as peek, under its own service type).
package discover

import (
	"context"
	"net"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/grandcat/zeroconf"
)

const service = "_sshpair._tcp"

// Host is a computer running `sshpair host`.
type Host struct {
	Name  string
	Alias string
	OS    string
	Addr  string // ip:port
}

// Advertise announces a waiting host. Call Shutdown on the result to stop.
func Advertise(name, alias string, port int) (*zeroconf.Server, error) {
	txt := []string{"v=1", "alias=" + alias, "os=" + runtime.GOOS}
	return zeroconf.Register(name, service, "local.", port, txt, nil)
}

// Browse lists hosts that answer within timeout.
func Browse(ctx context.Context, timeout time.Duration) ([]Host, error) {
	r, err := zeroconf.NewResolver(nil)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	entries := make(chan *zeroconf.ServiceEntry)
	if err := r.Browse(ctx, service, "local.", entries); err != nil {
		return nil, err
	}
	seen := map[string]Host{}
	for {
		select {
		case e, ok := <-entries:
			if !ok {
				return collect(seen), nil
			}
			if h := fromEntry(e); h.Addr != "" {
				seen[h.Name+"|"+h.Addr] = h
			}
		case <-ctx.Done():
			return collect(seen), nil
		}
	}
}

func fromEntry(e *zeroconf.ServiceEntry) Host {
	h := Host{Name: strings.ReplaceAll(e.Instance, `\`, "")}
	for _, t := range e.Text {
		k, v, _ := strings.Cut(t, "=")
		switch k {
		case "alias":
			h.Alias = v
		case "os":
			h.OS = v
		}
	}
	var ip net.IP
	if len(e.AddrIPv4) > 0 {
		ip = e.AddrIPv4[0]
	} else if len(e.AddrIPv6) > 0 {
		ip = e.AddrIPv6[0]
	}
	if ip != nil {
		h.Addr = net.JoinHostPort(ip.String(), strconv.Itoa(e.Port))
	}
	return h
}

func collect(m map[string]Host) []Host {
	out := make([]Host, 0, len(m))
	for _, h := range m {
		out = append(out, h)
	}
	return out
}
