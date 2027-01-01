package proxy

import (
	"context"
	"net"
	"net/netip"
	"strings"
)

// VerifiedBotCIDRs contains well-known search-crawler ranges so SEO stays safe
// out of the box without manual allow_cidrs configuration.
// (Operators can extend via server.allow_cidrs in baffle.yaml.)
var VerifiedBotCIDRs = []string{
	"66.249.64.0/19",   // Googlebot
	"64.233.160.0/19",  // Google
	"157.55.39.0/24",   // Bingbot
	"207.46.13.0/24",   // Bingbot
	"40.77.167.0/24",   // Bingbot
	"2001:4860:4801::/48", // Googlebot IPv6
}

var verifiedBotPrefixes = parseCIDRs(VerifiedBotCIDRs)

func parseCIDRs(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func isVerifiedGoodBot(ipStr string) bool {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	return inPrefixes(addr.Unmap(), verifiedBotPrefixes)
}

// VerifyFCrDNS performs forward-confirmed reverse DNS verification (PTR -> A/AAAA)
// against allowed domain suffixes (e.g. ".googlebot.com", ".search.msn.com").
func VerifyFCrDNS(ctx context.Context, ipStr string, allowedSuffixes []string) bool {
	resolver := net.DefaultResolver
	names, err := resolver.LookupAddr(ctx, ipStr)
	if err != nil || len(names) == 0 {
		return false
	}
	for _, name := range names {
		clean := strings.TrimSuffix(strings.ToLower(name), ".")
		matched := false
		for _, sfx := range allowedSuffixes {
			if strings.HasSuffix(clean, strings.ToLower(sfx)) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		addrs, err := resolver.LookupHost(ctx, clean)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if a == ipStr {
				return true
			}
		}
	}
	return false
}

// BuildRobotsTxt appends Disallow directives for decoy prefix zones so compliant
// crawlers stay out of trap routes.
func BuildRobotsTxt(base string, prefixZones []string) string {
	var b strings.Builder
	trimmed := strings.TrimSpace(base)
	if trimmed == "" {
		b.WriteString("User-agent: *\nAllow: /\n")
	} else {
		b.WriteString(trimmed)
		b.WriteByte('\n')
	}
	for _, z := range prefixZones {
		if z == "" {
			continue
		}
		if !strings.Contains(trimmed, "Disallow: "+z) {
			b.WriteString("Disallow: ")
			b.WriteString(z)
			b.WriteByte('\n')
		}
	}
	return b.String()
}
