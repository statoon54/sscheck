// Package config provides the YAML configuration shared by the CLI and the GUI.
package config

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/statoon54/sscheck/internal/checker"
)

// Config is the persisted user configuration.
type Config struct {
	Headers         map[string]string `yaml:"headers,omitempty"`
	Method          string            `yaml:"method"`
	Port            string            `yaml:"port,omitempty"`
	Proxy           string            `yaml:"proxy,omitempty"`
	Cookie          string            `yaml:"cookie,omitempty"`
	Theme           string            `yaml:"theme"` // system | light | dark (GUI only)
	Workers         int               `yaml:"workers"`
	Timeout         int               `yaml:"timeout"` // seconds
	DisableSSL      bool              `yaml:"disable_ssl"`
	FollowRedirects bool              `yaml:"follow_redirects"`
	RedirectCheck   bool              `yaml:"redirect_check"` // HTTP to HTTPS redirection check
	// HSTSPreloadCheck sends each scanned domain to hstspreload.org.
	HSTSPreloadCheck bool `yaml:"hsts_preload_check"`
	ShowInfo         bool `yaml:"show_info"`
	ShowCache        bool `yaml:"show_cache"`
	ShowDeprecated   bool `yaml:"show_deprecated"`
	ShowCookies      bool `yaml:"show_cookies"`
	ShowCORS         bool `yaml:"show_cors"`
	NoSummary        bool `yaml:"no_summary"`
}

// ValidationError reports the first invalid field, named as in the YAML file.
type ValidationError struct {
	Field string
	Msg   string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("invalid %s: %s", e.Field, e.Msg)
}

// Default returns the configuration matching the CLI flag defaults.
func Default() Config {
	return Config{
		Workers:         10,
		Method:          "GET",
		Timeout:         10,
		FollowRedirects: true,
		RedirectCheck:   true,
		Theme:           "system",
	}
}

// Path returns the default configuration file location.
func Path() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate user config dir: %w", err)
	}
	return filepath.Join(dir, "sscheck", "config.yaml"), nil
}

// Load reads the configuration at path. A missing file yields Default().
func Load(path string) (Config, error) {
	c := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return c, nil
		}
		return Config{}, fmt.Errorf("read %s: %w", path, err)
	}
	if err := yaml.Unmarshal(data, &c); err != nil {
		return Config{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return c, nil
}

// Save atomically writes c to path with 0600 permissions.
func Save(path string, c Config) error { //nolint:gocritic // public API takes Config by value
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	tmp, err := writeTemp(dir, data)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp) //nolint:errcheck // best-effort cleanup
		return fmt.Errorf("replace config: %w", err)
	}
	return nil
}

// writeTemp writes data to a new 0600 temporary file in dir and returns its path.
func writeTemp(dir string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, ".config-*.yaml")
	if err != nil {
		return "", fmt.Errorf("create temp config: %w", err)
	}
	werr := f.Chmod(0o600)
	if werr == nil {
		_, werr = f.Write(data)
	}
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(f.Name()) //nolint:errcheck // best-effort cleanup
		return "", fmt.Errorf("write temp config: %w", werr)
	}
	return f.Name(), nil
}

// Validate returns a *ValidationError for the first invalid field.
func (c Config) Validate() error { //nolint:gocritic // value receiver by design
	if c.Workers < 1 || c.Workers > 100 {
		return &ValidationError{"workers", "must be between 1 and 100"}
	}
	if c.Timeout < 1 || c.Timeout > 300 {
		return &ValidationError{"timeout", "must be between 1 and 300 seconds"}
	}
	if !slices.Contains([]string{"HEAD", "GET", "POST", "PUT", "DELETE"}, strings.ToUpper(c.Method)) {
		return &ValidationError{"method", "must be one of HEAD, GET, POST, PUT, DELETE"}
	}
	if c.Port != "" {
		if p, err := strconv.Atoi(c.Port); err != nil || p < 1 || p > 65535 {
			return &ValidationError{"port", "must be empty or between 1 and 65535"}
		}
	}
	if c.Proxy != "" {
		u, err := url.Parse(c.Proxy)
		if err != nil || u.Hostname() == "" || !slices.Contains([]string{"http", "https", "socks5"}, u.Scheme) {
			return &ValidationError{"proxy", "must be an http, https or socks5 URL with a host"}
		}
	}
	for name := range c.Headers {
		if strings.TrimSpace(name) == "" {
			return &ValidationError{"headers", "header name must not be empty"}
		}
	}
	if !slices.Contains([]string{"system", "light", "dark"}, c.Theme) {
		return &ValidationError{"theme", "must be one of system, light, dark"}
	}
	return nil
}

// Options converts the configuration to checker options.
func (c Config) Options() checker.Options { //nolint:gocritic // value receiver by design
	return checker.Options{
		CustomHeaders:    maps.Clone(c.Headers),
		Port:             c.Port,
		Cookie:           c.Cookie,
		Method:           strings.ToUpper(c.Method),
		ProxyURL:         c.Proxy,
		Timeout:          c.Timeout,
		Workers:          c.Workers,
		DisableSSL:       c.DisableSSL,
		ShowInfo:         c.ShowInfo,
		ShowCache:        c.ShowCache,
		ShowDeprecated:   c.ShowDeprecated,
		ShowCookies:      c.ShowCookies,
		ShowCORS:         c.ShowCORS,
		FollowRedirects:  c.FollowRedirects,
		RedirectCheck:    c.RedirectCheck,
		HSTSPreloadCheck: c.HSTSPreloadCheck,
	}
}
