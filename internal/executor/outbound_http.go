package executor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

func dialPublicOutboundAddress(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid outbound address: %w", err)
	}
	addresses, err := lookupOutboundAddresses(ctx, host)
	if err != nil {
		return nil, err
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return dialResolvedPublicAddresses(ctx, network, port, addresses, dialer.DialContext)
}

func dialResolvedPublicAddresses(ctx context.Context, network, port string, addresses []netip.Addr, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	if err := validatePublicOutboundAddresses(addresses); err != nil {
		return nil, err
	}
	var lastErr error
	for _, addr := range addresses {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn, err := dial(ctx, network, net.JoinHostPort(addr.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("connect to outbound host: %w", lastErr)
}

func checkPublicOutboundHost(ctx context.Context, host string) error {
	addresses, err := lookupOutboundAddresses(ctx, host)
	if err != nil {
		return err
	}
	return validatePublicOutboundAddresses(addresses)
}

func lookupOutboundAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if host == "" {
		return nil, fmt.Errorf("invalid outbound host")
	}

	if literal, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{literal}, nil
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func validatePublicOutboundAddresses(addresses []netip.Addr) error {
	if len(addresses) == 0 {
		return fmt.Errorf("outbound host has no addresses")
	}
	// Validate the complete DNS answer before attempting any connection. This
	// prevents a mixed public/private answer from being accepted based on order.
	for _, addr := range addresses {
		if !isPublicOutboundIP(addr) {
			return fmt.Errorf("outbound host resolved to a non-public address")
		}
	}
	return nil
}

func isPublicOutboundIP(addr netip.Addr) bool {
	if addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, prefix := range []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("100::/64"),
		netip.MustParsePrefix("2001::/23"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("3fff::/20"),
		netip.MustParsePrefix("5f00::/16"),
		netip.MustParsePrefix("fec0::/10"),
	} {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

// HTTP client errors can contain signed URLs, credentials or notification content.
func outboundRequestError(err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return errors.New("outbound HTTP request failed")
}
