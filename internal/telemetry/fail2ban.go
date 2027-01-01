package telemetry

import "fmt"

// FormatFail2BanLine returns a grep-friendly WARN log line consumable by Fail2Ban filters.
// Example filter regex: baffle_ban remote_addr=<HOST>
func FormatFail2BanLine(ip, reason string) string {
	return fmt.Sprintf("WARN baffle_ban remote_addr=%s reason=%s", ip, reason)
}
