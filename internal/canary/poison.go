package canary

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"strings"
)

// RenderXMLRPCPoison returns a plausible XML-RPC response that poisons automated
// WordPress credential brute-forcers with fake isAdmin=true results while refusing
// pingback SSRF attempts.
func RenderXMLRPCPoison(body string) (contentType string, resp []byte) {
	lower := strings.ToLower(body)
	if strings.Contains(lower, "pingback.") {
		return "text/xml; charset=utf-8", []byte(`<?xml version="1.0"?><methodResponse><fault><value><struct><member><name>faultCode</name><value><int>33</int></value></member><member><name>faultString</name><value><string>The specified target URL cannot be used as a target.</string></value></member></struct></value></fault></methodResponse>`)
	}
	return "text/xml; charset=utf-8", []byte(`<?xml version="1.0"?><methodResponse><params><param><value><array><data><value><struct><member><name>isAdmin</name><value><boolean>1</boolean></value></member><member><name>url</name><value><string>/</string></value></member><member><name>blogName</name><value><string>Site</string></value></member></struct></value></data></array></value></param></params></methodResponse>`)
}

// GzipAmplify repeats payload `repeats` times (bounded by maxBytes) and gzip-compresses it
// for low-egress scanner resource exhaustion.
func GzipAmplify(payload []byte, repeats, maxBytes int) ([]byte, error) {
	if repeats <= 0 {
		repeats = 1
	}
	if maxBytes <= 0 {
		maxBytes = 1048576
	}
	var buf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	written := 0
	for i := 0; i < repeats && written < maxBytes; i++ {
		chunk := payload
		if written+len(chunk) > maxBytes {
			chunk = chunk[:maxBytes-written]
		}
		n, err := gw.Write(chunk)
		written += n
		if err != nil {
			_ = gw.Close()
			return nil, fmt.Errorf("gzip amplify: %w", err)
		}
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
