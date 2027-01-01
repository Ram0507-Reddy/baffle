package waf

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Rule represents a compiled inline WAF detection rule.
type Rule struct {
	ID      string
	Pattern *regexp.Regexp
}

var defaultRules = []Rule{
	{ID: "sqli", Pattern: regexp.MustCompile(`(?i)(\bunion\b\s+\bselect\b|\bor\b\s+1\s*=\s*1|\bdrop\b\s+\btable\b|'\s*or\s*'|--\s|;\s*exec\b)`)},
	{ID: "xss", Pattern: regexp.MustCompile(`(?i)(<\s*script\b|javascript:|onerror\s*=|onload\s*=|<\s*iframe\b)`)},
	{ID: "path_traversal", Pattern: regexp.MustCompile(`(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e\\)`)},
	{ID: "ssrf", Pattern: regexp.MustCompile(`(?i)(169\.254\.169\.254|metadata\.google\.internal|http://127\.0\.0\.1|http://localhost)`)},
	{ID: "cmdi", Pattern: regexp.MustCompile(`(?i)(;\s*(cat|ls|id|whoami|curl|wget|bash|sh)\b|\|\s*(cat|sh|bash)\b|\$\([^)]+\)|` + "`" + `[^` + "`" + `]+` + "`" + `)`)},
}

var allowedMethods = map[string]bool{
	http.MethodGet:     true,
	http.MethodHead:    true,
	http.MethodPost:    true,
	http.MethodPut:     true,
	http.MethodPatch:   true,
	http.MethodDelete:  true,
	http.MethodOptions: true,
}

// CheckMethod returns false if the HTTP method is disallowed.
func CheckMethod(method string) bool {
	return allowedMethods[method]
}

// Inspect scans the request URI, decoded query string, and header values.
// Returns (ruleID, true) on the first match.
func Inspect(r *http.Request) (string, bool) {
	raw := r.URL.RequestURI()
	decoded, err := url.QueryUnescape(raw)
	if err != nil {
		decoded = raw
	}
	for _, sample := range []string{raw, decoded, r.UserAgent(), r.Referer()} {
		if sample == "" {
			continue
		}
		for _, rule := range defaultRules {
			if rule.Pattern.MatchString(sample) {
				return rule.ID, true
			}
		}
	}
	return "", false
}

// ApplySecurityHeaders sets strict baseline security response headers if absent.
func ApplySecurityHeaders(h http.Header) {
	if h.Get("X-Content-Type-Options") == "" {
		h.Set("X-Content-Type-Options", "nosniff")
	}
	if h.Get("X-Frame-Options") == "" {
		h.Set("X-Frame-Options", "DENY")
	}
	if h.Get("Referrer-Policy") == "" {
		h.Set("Referrer-Policy", "no-referrer")
	}
	if h.Get("Strict-Transport-Security") == "" {
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
	if h.Get("Content-Security-Policy") == "" {
		h.Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline' 'unsafe-eval' https: data:;")
	}
}

// IsBodyTooLarge returns true when Content-Length exceeds maxBytes.
func IsBodyTooLarge(r *http.Request, maxBytes int64) bool {
	if maxBytes <= 0 {
		return false
	}
	return r.ContentLength > maxBytes && !strings.EqualFold(r.Method, http.MethodGet)
}
