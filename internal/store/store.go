// Package store keeps the on-disk account and proxy configuration (0600).
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Config is the on-disk account+proxy state.
type Config struct {
	Token     string `json:"token,omitempty"`
	SOCKS5    string `json:"socks5,omitempty"`
	SOCKSUser string `json:"socks5_user,omitempty"`
	SOCKSPass string `json:"socks5_pass,omitempty"`
}

// Path honours XDG_CONFIG_HOME.
func Path() (string, error) {
	config := os.Getenv("XDG_CONFIG_HOME")
	if config == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		config = filepath.Join(home, ".config")
	}
	return filepath.Join(config, "privaein", "config.json"), nil
}

// Load reads the config; a missing file yields an empty one.
func Load() (*Config, error) {
	path, err := Path()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Config{}, nil
	}
	if err != nil {
		return nil, err
	}
	config := &Config{}
	if err := json.Unmarshal(data, config); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return config, nil
}

// Save writes the config with private-file permissions.
func Save(config *Config) error {
	path, err := Path()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// ResolveProxy splits a socks5://[user:pass@]host:port URL into dial fields.
func ResolveProxy(raw string) (addr, user, pass string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", "", nil
	}
	if !strings.HasPrefix(raw, "socks5://") && !strings.HasPrefix(raw, "socks5h://") {
		return "", "", "", errors.New("only socks5:// and socks5h:// proxies are supported")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", "", "", fmt.Errorf("proxy url: %w", err)
	}
	port := parsed.Port()
	if port == "" {
		port = "1080"
	}
	host := strings.Trim(parsed.Hostname(), "[]")
	secret := ""
	if parsed.User != nil {
		secret, _ = parsed.User.Password()
	}
	return net.JoinHostPort(host, port), parsed.User.Username(), secret, nil
}
