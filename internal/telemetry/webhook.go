package telemetry

import (
	"encoding/json"
	"fmt"
	"strings"
)

// FormatWebhookPayload auto-detects Slack, Discord, and Microsoft Teams webhook URLs
// and wraps the event into a native rich message payload.
func FormatWebhookPayload(webhookURL string, ev Event) ([]byte, error) {
	u := strings.ToLower(webhookURL)
	summary := fmt.Sprintf("[%s] %s %s %s (score=%d, ip=%s, canary=%s)",
		ev.Mode, ev.Event, ev.Method, ev.Path, ev.Score, ev.ClientIP, ev.CanaryID)

	switch {
	case strings.Contains(u, "hooks.slack.com"):
		return json.Marshal(map[string]any{"text": "Baffle Alert: " + summary})
	case strings.Contains(u, "discord.com/api/webhooks") || strings.Contains(u, "discordapp.com/api/webhooks"):
		return json.Marshal(map[string]any{
			"embeds": []map[string]any{{
				"title":       "Baffle Security Alert",
				"description": summary,
				"color":       15158332,
			}},
		})
	case strings.Contains(u, "webhook.office.com") || strings.Contains(u, "office.com"):
		return json.Marshal(map[string]any{
			"type": "message",
			"text": "Baffle Alert: " + summary,
		})
	default:
		return json.Marshal(ev)
	}
}
