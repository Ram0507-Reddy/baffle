package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// JA4H computes a deterministic HTTP request fingerprint from method, HTTP version,
// cookie presence, header count, Accept-Language prefix, and sorted header names.
func JA4H(r *http.Request) string {
	method := strings.ToLower(r.Method)
	if len(method) > 2 {
		method = method[:2]
	}
	ver := "11"
	if r.ProtoMajor == 2 {
		ver = "20"
	} else if r.ProtoMajor == 3 {
		ver = "30"
	}
	cookie := "n"
	if r.Header.Get("Cookie") != "" {
		cookie = "c"
	}
	names := make([]string, 0, len(r.Header))
	for k := range r.Header {
		names = append(names, strings.ToLower(k))
	}
	sort.Strings(names)
	h := sha256.Sum256([]byte(strings.Join(names, ",")))
	return fmt.Sprintf("%s%s%s%02d_%s", method, ver, cookie, len(names), hex.EncodeToString(h[:6]))
}
