package config

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Config holds all application configuration
type Config struct {
	// Server settings
	Port string

	// 1Password Connect settings
	OPConnectHost  string
	OPConnectToken string

	// Telegram settings
	TelegramBotToken string
	TelegramChatID   int64

	// Request settings
	RequestTTL      time.Duration
	CleanupInterval time.Duration

	// SessionTTLs are the approval window lengths the approver can pick from,
	// shortest first. Empty means windows are never offered.
	SessionTTLs []time.Duration

	// Webhook settings
	WebhookBaseURL string
}

// Load reads configuration from environment variables
func Load() (*Config, error) {
	cfg := &Config{
		Port:             getEnvDefault("PORT", "8080"),
		OPConnectHost:    os.Getenv("OP_CONNECT_HOST"),
		OPConnectToken:   readSecretOrEnv("op_connect_token", "OP_CONNECT_TOKEN"),
		TelegramBotToken: readSecretOrEnv("telegram_bot_token", "TELEGRAM_BOT_TOKEN"),
		WebhookBaseURL:   os.Getenv("WEBHOOK_BASE_URL"),
		RequestTTL:       getDurationDefault("REQUEST_TTL", 15*time.Minute),
		CleanupInterval:  getDurationDefault("CLEANUP_INTERVAL", 5*time.Minute),
	}

	// Parse Telegram chat ID
	chatIDStr := readSecretOrEnv("telegram_chat_id", "TELEGRAM_CHAT_ID")
	if chatIDStr != "" {
		chatID, err := strconv.ParseInt(chatIDStr, 10, 64)
		if err != nil {
			return nil, errors.New("invalid TELEGRAM_CHAT_ID: must be an integer")
		}
		cfg.TelegramChatID = chatID
	}

	cfg.SessionTTLs = slices.Clone(defaultSessionTTLs)
	if value := os.Getenv("SESSION_TTL"); value != "" {
		ttls, err := parseSessionTTLs(value)
		if err != nil {
			return nil, fmt.Errorf("invalid SESSION_TTL: %w", err)
		}
		cfg.SessionTTLs = ttls
	}

	return cfg, nil
}

// defaultSessionTTLs are the approval window lengths offered when SESSION_TTL
// is not set: 8 hours, a day and a week.
var defaultSessionTTLs = []time.Duration{8 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour}

// maxSessionTTLs is how many window lengths can be offered. Each is a button
// on one row of the approval message, and more do not fit on a phone.
const maxSessionTTLs = 4

// parseSessionTTLs reads SESSION_TTL: a comma separated list of durations,
// returned shortest first. A single value of zero or less turns windows off.
func parseSessionTTLs(value string) ([]time.Duration, error) {
	entries := strings.Split(value, ",")
	if len(entries) == 1 {
		ttl, err := time.ParseDuration(strings.TrimSpace(value))
		if err != nil {
			return nil, errors.New("must be a duration like 8h, a list like 8h,24h,168h, or 0 to disable")
		}
		if ttl <= 0 {
			return nil, nil
		}
		return []time.Duration{ttl}, nil
	}

	if len(entries) > maxSessionTTLs {
		return nil, fmt.Errorf("lists %d window lengths, at most %d fit on the approval message", len(entries), maxSessionTTLs)
	}
	ttls := make([]time.Duration, 0, len(entries))
	for _, entry := range entries {
		ttl, err := time.ParseDuration(strings.TrimSpace(entry))
		if err != nil {
			return nil, fmt.Errorf("%q is not a duration like 8h or 168h", strings.TrimSpace(entry))
		}
		if ttl <= 0 {
			return nil, fmt.Errorf("%q in a list must be longer than zero; set SESSION_TTL=0 alone to disable", strings.TrimSpace(entry))
		}
		if slices.Contains(ttls, ttl) {
			return nil, fmt.Errorf("lists %s twice", ttl)
		}
		ttls = append(ttls, ttl)
	}
	slices.Sort(ttls)
	return ttls, nil
}

// Validate checks that required configuration is present
func (c *Config) Validate() error {
	if c.OPConnectHost == "" {
		return errors.New("OP_CONNECT_HOST is required")
	}
	if c.OPConnectToken == "" {
		return errors.New("OP_CONNECT_TOKEN is required")
	}
	if c.TelegramBotToken == "" {
		return errors.New("TELEGRAM_BOT_TOKEN is required")
	}
	if c.TelegramChatID == 0 {
		return errors.New("TELEGRAM_CHAT_ID is required")
	}
	return nil
}

// getEnvDefault returns the environment variable value or a default
func getEnvDefault(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// getDurationDefault parses a duration from env or returns the default
func getDurationDefault(key string, defaultValue time.Duration) time.Duration {
	if value := os.Getenv(key); value != "" {
		if d, err := time.ParseDuration(value); err == nil {
			return d
		}
	}
	return defaultValue
}

// readSecretOrEnv tries to read from OpenFaaS secret file first, then env var
func readSecretOrEnv(secretName, envName string) string {
	// OpenFaaS mounts secrets at /var/openfaas/secrets/
	secretPath := "/var/openfaas/secrets/" + secretName
	if data, err := os.ReadFile(secretPath); err == nil {
		return string(data)
	}

	return os.Getenv(envName)
}
