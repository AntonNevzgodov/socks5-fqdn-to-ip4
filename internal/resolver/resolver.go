package resolver

import (
	"context"
	"errors"
	"fmt"
	"net"
)

var ErrNoAddresses = errors.New("host has no usable IP addresses")

type LookupIPAddrer interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

type PreferIPv4 struct {
	Resolver LookupIPAddrer
}

func (r PreferIPv4) ResolveIP(ctx context.Context, host string) (net.IP, error) {
	resolver := r.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	addrs, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("lookup %q: %w", host, err)
	}

	var firstIPv6 net.IP
	for _, addr := range addrs {
		if ipv4 := addr.IP.To4(); ipv4 != nil {
			return ipv4, nil
		}
		if firstIPv6 == nil && addr.IP.To16() != nil {
			firstIPv6 = addr.IP
		}
	}

	if firstIPv6 != nil {
		return firstIPv6, nil
	}

	return nil, ErrNoAddresses
}
