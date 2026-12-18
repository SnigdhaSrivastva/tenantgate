// Package egress enforces where the gateway may send traffic.
//
// In air-gapped / sovereign mode the gateway must never reach the public
// internet, even if a misconfigured upstream or a DNS change points it there.
// The check runs inside the dialer, after DNS resolution and immediately before
// the TCP connect, so it also defeats DNS-rebinding tricks that a URL check
// alone would miss.
package egress

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// Guard decides whether a resolved IP may be dialed.
type Guard struct {
	AirGapped bool
	Allowed   []netip.Prefix // extra CIDRs permitted in air-gapped mode
}

// Permit reports whether ip is reachable under the current policy.
func (g Guard) Permit(ip netip.Addr) bool {
	if !g.AirGapped {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	for _, p := range g.Allowed {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ErrBlocked is returned when a connection would leave the permitted network.
type ErrBlocked struct{ Addr string }

func (e ErrBlocked) Error() string {
	return fmt.Sprintf("egress blocked by air-gap policy: %s is not a private address", e.Addr)
}

// Dialer returns a net.Dialer whose Control hook enforces the guard.
func (g Guard) Dialer() *net.Dialer {
	return &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			if !g.Permit(ap.Addr()) {
				return ErrBlocked{Addr: address}
			}
			return nil
		},
	}
}

// DialContext is a convenience for http.Transport.DialContext.
func (g Guard) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return g.Dialer().DialContext(ctx, network, addr)
}
