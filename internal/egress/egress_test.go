package egress

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestPermit(t *testing.T) {
	open := Guard{}
	if !open.Permit(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("non-airgapped guard must allow public IPs")
	}
	g := Guard{AirGapped: true, Allowed: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}}
	cases := map[string]bool{
		"10.1.2.3": true, "172.16.0.9": true, "192.168.1.1": true, "127.0.0.1": true,
		"::1": true, "fd00::1": true, "100.64.1.1": true, "::ffff:10.0.0.1": true,
		"8.8.8.8": false, "1.1.1.1": false, "2606:4700::1111": false,
	}
	for ip, want := range cases {
		if got := g.Permit(netip.MustParseAddr(ip)); got != want {
			t.Errorf("Permit(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestDialerBlocksBeforeConnect(t *testing.T) {
	g := Guard{AirGapped: true}
	_, err := g.DialContext(context.Background(), "tcp", "1.1.1.1:443")
	var blocked ErrBlocked
	if !errors.As(err, &blocked) {
		t.Fatalf("expected ErrBlocked, got %v", err)
	}
}
