package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gookit/color"
	"github.com/spf13/cobra"
	"github.com/xuri/excelize/v2"

	"github.com/statoon54/sscheck/internal/checker"
	"github.com/statoon54/sscheck/internal/config"
)

func TestGetScoreColor(t *testing.T) {
	tests := []struct {
		name     string
		score    int
		expected color.Color
	}{
		{"score 100 should be green", 100, color.Green},
		{"score 90 should be green", 90, color.Green},
		{"score 89 should be yellow", 89, color.Yellow},
		{"score 70 should be yellow", 70, color.Yellow},
		{"score 50 should be yellow", 50, color.Magenta},
		{"score 49 should be red", 49, color.Red},
		{"score 0 should be red", 0, color.Red},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getScoreColor(tt.score)
			if result != tt.expected {
				t.Errorf("getScoreColor(%d) = %v, want %v", tt.score, result, tt.expected)
			}
		})
	}
}

func TestGetGradeColor(t *testing.T) {
	tests := []struct {
		name     string
		grade    string
		expected color.Color
	}{
		{"A+ should be green", "A+", color.Green},
		{"A should be green", "A", color.Green},
		{"A- should be green", "A-", color.Green},
		{"B+ should be yellow", "B+", color.Yellow},
		{"B should be yellow", "B", color.Yellow},
		{"B- should be yellow", "B-", color.Yellow},
		{"C should be yellow", "C", color.Magenta},
		{"D should be yellow", "D", color.Red},
		{"F should be red", "F", color.Red},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getGradeColor(tt.grade)
			if result != tt.expected {
				t.Errorf("getGradeColor(%s) = %v, want %v", tt.grade, result, tt.expected)
			}
		})
	}
}

func TestParseCustomHeaders(t *testing.T) {
	tests := []struct {
		name     string
		headers  []string
		expected map[string]string
	}{
		{
			name:     "empty headers",
			headers:  []string{},
			expected: map[string]string{},
		},
		{
			name:    "single header",
			headers: []string{"X-Custom: value"},
			expected: map[string]string{
				"X-Custom": "value",
			},
		},
		{
			name:    "multiple headers",
			headers: []string{"X-Custom: value", "Authorization: Bearer token"},
			expected: map[string]string{
				"X-Custom":      "value",
				"Authorization": "Bearer token",
			},
		},
		{
			name:    "header with colon in value",
			headers: []string{"X-Custom: key:value:test"},
			expected: map[string]string{
				"X-Custom": "key:value:test",
			},
		},
		{
			name:    "header with spaces",
			headers: []string{"  X-Custom  :  value  "},
			expected: map[string]string{
				"X-Custom": "value",
			},
		},
		{
			name:     "invalid header without colon",
			headers:  []string{"Invalid-Header"},
			expected: map[string]string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := parseCustomHeaders(tt.headers)
			if len(result) != len(tt.expected) {
				t.Errorf(
					"parseCustomHeaders() returned %d headers, want %d",
					len(result),
					len(tt.expected),
				)
			}
			for key, expectedValue := range tt.expected {
				if result[key] != expectedValue {
					t.Errorf(
						"parseCustomHeaders()[%s] = %s, want %s",
						key,
						result[key],
						expectedValue,
					)
				}
			}
		})
	}
}

func TestLoadTargetsFromFile(t *testing.T) {
	// Create a temporary test file
	tmpfile := t.TempDir() + "/hosts.txt"
	content := `# Comment line
example.com
https://google.com

# Another comment
github.com
`
	if err := os.WriteFile(tmpfile, []byte(content), 0600); err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}

	targets, err := loadTargetsFromFile(tmpfile)
	if err != nil {
		t.Fatalf("loadTargetsFromFile() error = %v", err)
	}

	expected := []string{"example.com", "https://google.com", "github.com"}
	if len(targets) != len(expected) {
		t.Errorf("loadTargetsFromFile() returned %d targets, want %d", len(targets), len(expected))
	}

	for i, target := range targets {
		if target != expected[i] {
			t.Errorf("loadTargetsFromFile()[%d] = %s, want %s", i, target, expected[i])
		}
	}
}

func TestLoadTargetsFromFileNotFound(t *testing.T) {
	_, err := loadTargetsFromFile("/nonexistent/file.txt")
	if err == nil {
		t.Error("loadTargetsFromFile() should return error for nonexistent file")
	}
}

func TestLoadTargetsFromFileEmpty(t *testing.T) {
	tmpfile := t.TempDir() + "/empty.txt"
	if err := os.WriteFile(tmpfile, []byte(""), 0600); err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}

	targets, err := loadTargetsFromFile(tmpfile)
	if err != nil {
		t.Fatalf("loadTargetsFromFile() error = %v", err)
	}

	if len(targets) != 0 {
		t.Errorf("loadTargetsFromFile() returned %d targets, want 0", len(targets))
	}
}

// resolveWith builds a fresh command, parses args and resolves the config.
func resolveWith(t *testing.T, yaml string, args ...string) (config.Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if yaml != "" {
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := &cobra.Command{Use: "x"}
	registerFlags(cmd)
	if err := cmd.ParseFlags(append([]string{"--config", path}, args...)); err != nil {
		t.Fatal(err)
	}
	return resolveConfig(cmd)
}

func TestResolveConfigNoFileUsesDefaults(t *testing.T) {
	cfg, err := resolveWith(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg, config.Default()) {
		t.Errorf("got %+v, want defaults", cfg)
	}
}

func TestResolveConfigFileValues(t *testing.T) {
	cfg, err := resolveWith(t, "workers: 30\nmethod: GET\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Workers != 30 || cfg.Method != "GET" {
		t.Errorf("got workers=%d method=%s", cfg.Workers, cfg.Method)
	}
}

func TestResolveConfigFlagWins(t *testing.T) {
	cfg, err := resolveWith(t, "workers: 30\nmethod: GET\n", "-w", "5")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Workers != 5 || cfg.Method != "GET" {
		t.Errorf("got workers=%d method=%s", cfg.Workers, cfg.Method)
	}
}

func TestResolveConfigHeadersMerge(t *testing.T) {
	cfg, err := resolveWith(t, "headers:\n  X-A: \"1\"\n  X-B: \"2\"\n", "-H", "X-B: 9")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"X-A": "1", "X-B": "9"}
	if !reflect.DeepEqual(cfg.Headers, want) {
		t.Errorf("got %v, want %v", cfg.Headers, want)
	}
}

func TestResolveConfigInvalidFile(t *testing.T) {
	_, err := resolveWith(t, "workers: 0\n")
	if err == nil || !strings.Contains(err.Error(), "workers") {
		t.Errorf("got %v, want error mentioning workers", err)
	}
}

func TestResolveConfigFollowFalseFromFile(t *testing.T) {
	cfg, err := resolveWith(t, "follow_redirects: false\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FollowRedirects {
		t.Error("FollowRedirects = true, want false")
	}
}

func TestResolveConfigRedirectCheck(t *testing.T) {
	cfg, err := resolveWith(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.RedirectCheck {
		t.Error("RedirectCheck = false by default, want true")
	}
	cfg, err = resolveWith(t, "redirect_check: true\n", "--no-redirect-check")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RedirectCheck {
		t.Error("--no-redirect-check did not override the config file")
	}
	cfg, err = resolveWith(t, "redirect_check: false\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RedirectCheck {
		t.Error("redirect_check: false in the file was ignored")
	}
}

func TestResolveConfigHSTSPreloadCheck(t *testing.T) {
	cfg, err := resolveWith(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HSTSPreloadCheck {
		t.Error("HSTSPreloadCheck = true by default, want false")
	}
	cfg, err = resolveWith(t, "", "--hsts-preload-check")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.HSTSPreloadCheck {
		t.Error("--hsts-preload-check was ignored")
	}
	cfg, err = resolveWith(t, "hsts_preload_check: true\n")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.HSTSPreloadCheck {
		t.Error("hsts_preload_check: true in the file was ignored")
	}
	if !cfg.Options().HSTSPreloadCheck {
		t.Error("the option does not reach the checker")
	}
	cfg, err = resolveWith(t, "hsts_preload_check: true\n", "--hsts-preload-check=false")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HSTSPreloadCheck {
		t.Error("--hsts-preload-check=false did not override the config file")
	}
}

func TestResolveConfigFlagsNotValidated(t *testing.T) {
	cfg, err := resolveWith(t, "", "-m", "OPTIONS", "-w", "0", "--port", "abc")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Method != "OPTIONS" || cfg.Workers != 0 || cfg.Port != "abc" {
		t.Errorf("flags not passed through: %+v", cfg)
	}
}

func TestResolveConfigInvalidFileFlagDoesNotRescue(t *testing.T) {
	if _, err := resolveWith(t, "workers: 0\n", "-w", "5"); err == nil {
		t.Error("want error for invalid file")
	}
}

func TestResolveConfigFileHeadersKept(t *testing.T) {
	cfg, err := resolveWith(t, "headers:\n  X-A: \"1\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.Headers, map[string]string{"X-A": "1"}) {
		t.Errorf("got %v", cfg.Headers)
	}
}

func TestResolveConfigBrokenYAML(t *testing.T) {
	if _, err := resolveWith(t, "workers: [\n"); err == nil {
		t.Error("want error for broken YAML")
	}
}

// noConfigDir leaves the user config dir unknown, as without HOME.
func noConfigDir(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" || runtime.GOOS == "plan9" {
		t.Skip("the user config dir does not come from HOME here")
	}
	t.Setenv("HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	if _, err := config.Path(); err == nil {
		t.Skip("the user config dir is still known")
	}
}

func TestResolveConfigNoConfigDirUsesDefaults(t *testing.T) {
	noConfigDir(t)
	cmd := &cobra.Command{Use: "x"}
	registerFlags(cmd)
	if err := cmd.ParseFlags([]string{"-w", "5"}); err != nil {
		t.Fatal(err)
	}
	cfg, err := resolveConfig(cmd)
	if err != nil {
		t.Fatalf("without a config dir: %v, want the defaults", err)
	}
	want := config.Default()
	want.Workers = 5
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("got %+v, want %+v", cfg, want)
	}
}

func TestResolveConfigExplicitPathWithoutConfigDir(t *testing.T) {
	noConfigDir(t)
	if _, err := resolveWith(t, "workers: 0\n"); err == nil {
		t.Error("the --config file was not read")
	}
}

func TestResolveConfigErrorNamesPathOnce(t *testing.T) {
	for _, body := range []string{"workers: 0\n", "workers: [\n"} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := &cobra.Command{Use: "x"}
		registerFlags(cmd)
		if err := cmd.ParseFlags([]string{"--config", path}); err != nil {
			t.Fatal(err)
		}
		_, err := resolveConfig(cmd)
		if err == nil {
			t.Fatalf("%q: no error", body)
		}
		if n := strings.Count(err.Error(), path); n != 1 {
			t.Errorf("%q: error %q names the path %d times, want once", body, err, n)
		}
	}
}

func TestXLSXFlagWritesFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
	}))
	defer srv.Close()

	cfg := config.Default()
	opts := cfg.Options()
	opts.JSONOutput = true
	results := checker.New(&opts).CheckAll([]string{srv.URL})

	out := filepath.Join(t.TempDir(), "out.xlsx")
	if err := writeXLSXFile(out, results, &cfg, time.Now()); err != nil {
		t.Fatal(err)
	}
	f, err := excelize.OpenFile(out)
	if err != nil {
		t.Fatalf("exported file unreadable: %v", err)
	}
	defer f.Close() //nolint:errcheck // test cleanup
	rows, err := f.GetRows("Résultats")
	if err != nil || len(rows) != 2 {
		t.Errorf("rows = %v, err = %v", rows, err)
	}

	cmd := &cobra.Command{Use: "x"}
	registerFlags(cmd)
	if err := cmd.ParseFlags([]string{"--xlsx", "out.xlsx"}); err != nil {
		t.Fatalf("--xlsx flag not registered: %v", err)
	}
}

func TestXLSXMissingDirectoryIsError(t *testing.T) {
	out := filepath.Join(t.TempDir(), "nope", "out.xlsx")
	if err := writeXLSXFile(out, nil, &config.Config{}, time.Now()); err == nil {
		t.Fatal("expected an error for a nonexistent directory")
	}
	if _, err := os.Stat(filepath.Dir(out)); err == nil {
		t.Error("directory must not be created")
	}
}

func TestValidTargets(t *testing.T) {
	got, warnings := validTargets([]string{"Https://www.univ-lille.fr", "example.com", "https//bad.example", "ftp://x.org", "10.0.0.1"})
	warn := strings.Join(warnings, "\n") + "\n"
	want := []string{"https://www.univ-lille.fr", "example.com", "10.0.0.1"}
	if !slices.Equal(got, want) {
		t.Errorf("validTargets = %q, want %q", got, want)
	}
	for _, bad := range []string{`"https//bad.example"`, `"ftp://x.org"`} {
		if !strings.Contains(warn, bad) {
			t.Errorf("warnings %q do not name %s", warn, bad)
		}
	}
	if n := len(warnings); n != 2 {
		t.Errorf("%d warning lines, want 2", n)
	}
}

// scanMethod resolves the configuration from args (no config file) and
// returns the HTTP method the server sees for one scan.
func scanMethod(t *testing.T, args ...string) string {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method)
		mu.Unlock()
	}))
	defer srv.Close()

	cfg, err := resolveWith(t, "", args...)
	if err != nil {
		t.Fatal(err)
	}
	opts := cfg.Options()
	opts.JSONOutput = true
	checker.New(&opts).CheckAll([]string{srv.URL})
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 {
		t.Fatalf("server saw %v, want one request", seen)
	}
	return seen[0]
}

func TestScanUsesGETByDefault(t *testing.T) {
	if got := scanMethod(t); got != "GET" {
		t.Errorf("default method = %s, want GET", got)
	}
}

func TestScanMethodFlagHEAD(t *testing.T) {
	if got := scanMethod(t, "-m", "HEAD"); got != "HEAD" {
		t.Errorf("-m HEAD sent %s", got)
	}
}

func TestConfigFileHEADKept(t *testing.T) {
	cfg, err := resolveWith(t, "method: HEAD\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Method != "HEAD" {
		t.Errorf("Method = %s, want HEAD", cfg.Method)
	}
}

// printed returns what printResult writes to the standard output.
func printed(t *testing.T, r *checker.Result, noSummary bool) string {
	t.Helper()
	old := os.Stdout
	rd, wr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = wr
	printResult(r, &checker.Options{}, noSummary)
	os.Stdout = old
	if err := wr.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(rd)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestPrintResultShowsCertificateError(t *testing.T) {
	r := &checker.Result{Target: "x.test", EffectiveURL: "https://x.test/", Grade: "B", Score: 80,
		CertificateError: "tls: failed to verify certificate: x509: certificate has expired"}
	for _, noSummary := range []bool{false, true} {
		if out := printed(t, r, noSummary); !strings.Contains(out, "Certificate not trusted") ||
			!strings.Contains(out, "x509: certificate has expired") {
			t.Errorf("noSummary=%v: no certificate warning in:\n%s", noSummary, out)
		}
	}
	r.CertificateError = ""
	if out := printed(t, r, false); strings.Contains(out, "Certificate not trusted") {
		t.Errorf("warning without a certificate error:\n%s", out)
	}
}

// TestValidTargetsMasksCredentials checks that a warning about a target
// does not print its user and password.
func TestValidTargetsMasksCredentials(t *testing.T) {
	_, warnings := validTargets([]string{"ftp://alice:secret@x.org"})
	warn := strings.Join(warnings, "\n")
	if strings.Contains(warn, "alice") || strings.Contains(warn, "secret") || !strings.Contains(warn, `"ftp://***@x.org"`) {
		t.Errorf("warning = %q, want the target masked", warn)
	}
}
