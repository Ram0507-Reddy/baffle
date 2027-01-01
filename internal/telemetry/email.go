package telemetry

import (
	"fmt"
	"net/smtp"
	"os"
	"strings"
)

// EmailConfig reads SMTP credentials strictly from environment variables so secrets
// are never committed to config files or git.
type EmailConfig struct {
	Host string
	Port string
	User string
	Pass string
	To   string
}

func LoadEmailConfigFromEnv() EmailConfig {
	port := os.Getenv("SMTP_PORT")
	if port == "" {
		port = "587"
	}
	host := os.Getenv("SMTP_HOST")
	if host == "" {
		host = "smtp.gmail.com"
	}
	return EmailConfig{
		Host: host,
		Port: port,
		User: os.Getenv("SMTP_USER"),
		Pass: strings.ReplaceAll(os.Getenv("SMTP_PASS"), " ", ""),
		To:   os.Getenv("ALERT_EMAIL_TO"),
	}
}

func (c EmailConfig) Enabled() bool {
	return c.Host != "" && c.User != "" && c.Pass != "" && c.To != ""
}

// SendEmailAlert sends a plain-text security alert using Go's stdlib net/smtp.
func SendEmailAlert(cfg EmailConfig, ev Event) error {
	if !cfg.Enabled() {
		return nil
	}
	subject := fmt.Sprintf("[Baffle] %s on %s (score=%d)", ev.Event, ev.Path, ev.Score)
	body := fmt.Sprintf(
		"Baffle Security Alert\n\nTime:      %s\nMode:      %s\nEvent:     %s\nDecision:  %s\nScore:     %d\nClient IP: %s\nMethod:    %s\nPath:      %s\nCanary ID: %s\nBytes:     %d\n",
		ev.TS, ev.Mode, ev.Event, ev.Decision, ev.Score, ev.ClientIP, ev.Method, ev.Path, ev.CanaryID, ev.BytesSent,
	)
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s",
		cfg.User, cfg.To, subject, body)
	auth := smtp.PlainAuth("", cfg.User, cfg.Pass, cfg.Host)
	return smtp.SendMail(cfg.Host+":"+cfg.Port, auth, cfg.User, []string{cfg.To}, []byte(msg))
}
