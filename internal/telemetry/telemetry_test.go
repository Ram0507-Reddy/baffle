package telemetry

import "testing"

func TestIsSafeWebhookURL(t *testing.T) {
	cases := []struct {
		url  string
		want bool
	}{
		{"https://hooks.slack.com/services/T/B/X", true},
		{"http://127.0.0.1:8080/hook", false},
		{"http://localhost/hook", false},
		{"http://10.0.0.5/hook", false},
		{"http://169.254.169.254/latest/meta-data", false},
		{"ftp://example.com/hook", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsSafeWebhookURL(tc.url); got != tc.want {
			t.Fatalf("IsSafeWebhookURL(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}
