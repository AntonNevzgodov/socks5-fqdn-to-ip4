package resolver

import (
	"context"
	"net"
	"testing"
)

type stubLookupIPAddrer struct {
	addrs []net.IPAddr
	err   error
}

func (s stubLookupIPAddrer) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return s.addrs, s.err
}

func TestPreferIPv4ChoosesIPv4EvenWhenIPv6ComesFirst(t *testing.T) {
	t.Parallel()

	resolver := PreferIPv4{
		Resolver: stubLookupIPAddrer{
			addrs: []net.IPAddr{
				{IP: net.ParseIP("2001:db8::1")},
				{IP: net.ParseIP("198.51.100.10")},
			},
		},
	}

	ip, err := resolver.ResolveIP(context.Background(), "example.test")
	if err != nil {
		t.Fatalf("ResolveIP returned error: %v", err)
	}
	if got, want := ip.String(), "198.51.100.10"; got != want {
		t.Fatalf("ResolveIP() = %s, want %s", got, want)
	}
}

func TestPreferIPv4FallsBackToIPv6(t *testing.T) {
	t.Parallel()

	resolver := PreferIPv4{
		Resolver: stubLookupIPAddrer{
			addrs: []net.IPAddr{
				{IP: net.ParseIP("2001:db8::99")},
			},
		},
	}

	ip, err := resolver.ResolveIP(context.Background(), "ipv6-only.test")
	if err != nil {
		t.Fatalf("ResolveIP returned error: %v", err)
	}
	if got, want := ip.String(), "2001:db8::99"; got != want {
		t.Fatalf("ResolveIP() = %s, want %s", got, want)
	}
}
