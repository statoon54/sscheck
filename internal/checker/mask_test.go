package checker

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMaskURL(t *testing.T) {
	tests := []struct{ in, want string }{
		{"https://alice:secret@example.com/x?y=1", "https://***@example.com/x?y=1"},
		{"http://alice@example.com", "http://***@example.com"},
		{"alice:secret@example.com:8443/path", "***@example.com:8443/path"},
		{"https://example.com/a@b", "https://example.com/a@b"},
		{"https://example.com/?u=a@b", "https://example.com/?u=a@b"},
		{"example.com", "example.com"},
		{"https://[::1]:8443/", "https://[::1]:8443/"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := MaskURL(tt.in); got != tt.want {
			t.Errorf("MaskURL(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestMaskText(t *testing.T) {
	in := `Request failed: Get "https://alice:xxxxx@example.com/": dial tcp: lookup example.com: no such host`
	want := `Request failed: Get "https://***@example.com/": dial tcp: lookup example.com: no such host`
	if got := MaskText(in); got != want {
		t.Errorf("MaskText = %q, want %q", got, want)
	}
}

func TestStripURLCredentials(t *testing.T) {
	for in, want := range map[string]string{
		"https://***@example.com/x":   "https://example.com/x",
		"https://alice:s@example.com": "https://example.com",
		"https://example.com/a@b":     "https://example.com/a@b",
		"alice@example.com":           "example.com",
	} {
		if got := StripURLCredentials(in); got != want {
			t.Errorf("StripURLCredentials(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestCheckMasksCredentials checks that the user and password of a target
// show nowhere in the result, scanned or failed.
func TestCheckMasksCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	c := New(&Options{Timeout: 5, Method: "GET"})
	target := strings.Replace(srv.URL, "http://", "http://alice:secret@", 1)
	r := c.Check(target)
	if r.Error != "" {
		t.Fatalf("scan failed: %s", r.Error)
	}
	for name, v := range map[string]string{"Target": r.Target, "EffectiveURL": r.EffectiveURL} {
		if strings.Contains(v, "alice") || strings.Contains(v, "secret") {
			t.Errorf("%s = %q shows the credentials", name, v)
		}
		if !strings.Contains(v, "***@") {
			t.Errorf("%s = %q, want them masked as ***@", name, v)
		}
	}
	failed := c.Check("http://alice:secret@127.0.0.1:1/")
	if failed.Error == "" {
		t.Fatal("scan of a closed port did not fail")
	}
	if strings.Contains(failed.Error, "alice") || strings.Contains(failed.Error, "secret") || strings.Contains(failed.Target, "alice") {
		t.Errorf("failed scan shows the credentials: %q / %q", failed.Target, failed.Error)
	}
}
