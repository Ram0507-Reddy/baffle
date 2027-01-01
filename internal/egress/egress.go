package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

var ErrBlockedEgress = errors.New("egress blocked by policy")

// Firewall wraps net.Dialer.DialContext to block unexpected outbound SSRF/callback
// connections to loopback, private, link-local, or unspecified IP ranges.
type Firewall struct {
	dialer  *net.Dialer
	enforce bool
	onBlock func(addr string)
}

func NewFirewall(enforce bool, timeout time.Duration, onBlock func(addr string)) *Firewall {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &Firewall{
		dialer:  &net.Dialer{Timeout: timeout},
		enforce: enforce,
		onBlock: onBlock,
	}
}

func (f *Firewall) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil && isPrivateOrMeta(ip.Unmap()) {
			if f.onBlock != nil {
				f.onBlock(addr)
			}
			if f.enforce {
				return nil, ErrBlockedEgress
			}
		}
	}
	return f.dialer.DialContext(ctx, network, addr)
}

func isPrivateOrMeta(ip netip.Addr) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}
