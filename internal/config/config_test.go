package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestDefaultMatchesCLIFlags(t *testing.T) {
	want := Config{Workers: 10, Method: "GET", Timeout: 10, FollowRedirects: true, RedirectCheck: true, Theme: "system"}
	if got := Default(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Default() = %+v, want %+v", got, want)
	}
}

func TestLoadMissingFileReturnsDefault(t *testing.T) {
	got, err := Load(filepath.Join(t.TempDir(), "nope.yaml"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(got, Default()) {
		t.Fatalf("got %+v, want default", got)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "config.yaml")
	c := Default()
	c.Headers = map[string]string{"Authorization": "Bearer x"}
	c.Proxy = "http://proxy:8080"
	c.Cookie = "a=b"
	c.Theme = "dark"
	c.Port = "8443"
	c.ShowCORS = true
	c.RedirectCheck = false
	c.HSTSPreloadCheck = true
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, c) {
		t.Fatalf("got %+v, want %+v", got, c)
	}
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadPartialFileKeepsDefaults(t *testing.T) {
	got, err := Load(writeFile(t, "workers: 25\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Workers != 25 || got.Method != "GET" || got.Timeout != 10 || !got.FollowRedirects || !got.RedirectCheck || got.HSTSPreloadCheck {
		t.Fatalf("unexpected config %+v", got)
	}
}

func TestLoadUnknownKeysIgnored(t *testing.T) {
	if _, err := Load(writeFile(t, "future_option: 1\n")); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadInvalidYAML(t *testing.T) {
	if _, err := Load(writeFile(t, "workers: [")); err == nil {
		t.Fatal("expected error")
	}
}

func TestSaveFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permissions not applicable on Windows")
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := Save(path, Default()); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", fi.Mode().Perm())
	}
}

func TestSaveUnwritableDirKeepsOldFile(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs non-root POSIX")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	old := Default()
	old.Workers = 7
	if err := Save(path, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:errcheck // best effort
	other := Default()
	other.Workers = 50
	if err := Save(path, other); err == nil {
		t.Fatal("expected error")
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Workers != 7 {
		t.Fatalf("old file not preserved: %+v", got)
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name   string
		mod    func(*Config)
		field  string
		wantOK bool
	}{
		{"default", func(*Config) {}, "", true},
		{"lowercase method", func(c *Config) { c.Method = "get" }, "", true},
		{"workers 0", func(c *Config) { c.Workers = 0 }, "workers", false},
		{"workers 101", func(c *Config) { c.Workers = 101 }, "workers", false},
		{"timeout 0", func(c *Config) { c.Timeout = 0 }, "timeout", false},
		{"timeout 301", func(c *Config) { c.Timeout = 301 }, "timeout", false},
		{"method PATCH", func(c *Config) { c.Method = "PATCH" }, "method", false},
		{"port 0", func(c *Config) { c.Port = "0" }, "port", false},
		{"port 70000", func(c *Config) { c.Port = "70000" }, "port", false},
		{"port abc", func(c *Config) { c.Port = "abc" }, "port", false},
		{"port ok", func(c *Config) { c.Port = "8443" }, "", true},
		{"proxy ftp", func(c *Config) { c.Proxy = "ftp://x" }, "proxy", false},
		{"proxy no host", func(c *Config) { c.Proxy = "http://" }, "proxy", false},
		{"proxy socks5", func(c *Config) { c.Proxy = "socks5://h:1080" }, "", true},
		{"empty header", func(c *Config) { c.Headers = map[string]string{"": "v"} }, "headers", false},
		{"theme blue", func(c *Config) { c.Theme = "blue" }, "theme", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Default()
			tt.mod(&c)
			err := c.Validate()
			if tt.wantOK {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("want *ValidationError, got %v", err)
			}
			if ve.Field != tt.field {
				t.Fatalf("Field = %q, want %q", ve.Field, tt.field)
			}
		})
	}
}

func TestOptions(t *testing.T) {
	c := Default()
	c.Method = "get"
	c.Headers = map[string]string{"X-A": "b"}
	c.NoSummary = true
	c.Theme = "dark"
	c.Port = "8443"
	c.Proxy = "http://p:1"
	c.Cookie = "a=b"
	o := c.Options()
	if o.Method != "GET" || o.Workers != 10 || o.Timeout != 10 || !o.FollowRedirects || !o.RedirectCheck {
		t.Fatalf("unexpected options %+v", o)
	}
	if !reflect.DeepEqual(o.CustomHeaders, c.Headers) || o.Port != "8443" || o.ProxyURL != "http://p:1" || o.Cookie != "a=b" {
		t.Fatalf("unexpected options %+v", o)
	}
}

func TestLoadKeepsExplicitHEAD(t *testing.T) {
	got, err := Load(writeFile(t, "method: HEAD\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Method != "HEAD" {
		t.Fatalf("Method = %q, want HEAD", got.Method)
	}
}
