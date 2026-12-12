package targets

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{"empty", "", []string{}},
		{"blank and comments", "\n# comment\n  \na.com\n\t# other\nb.com\n", []string{"a.com", "b.com"}},
		{"spaces and tabs", "  a.com \t\n\tb.com\n", []string{"a.com", "b.com"}},
		{"crlf", "a.com\r\nb.com\r\n", []string{"a.com", "b.com"}},
		{"bom", "\ufeffa.com", []string{"a.com"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse(strings.NewReader(tt.in))
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if got == nil {
				t.Fatal("Parse() returned nil slice")
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Parse() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDedupe(t *testing.T) {
	in := []string{"https://A.com/", "a.com", "https://a.com", "b.com"}
	got, removed := Dedupe(in)
	want := []string{"https://A.com/", "a.com", "b.com"}
	if !reflect.DeepEqual(got, want) || removed != 1 {
		t.Errorf("Dedupe() = %v, %d; want %v, 1", got, removed, want)
	}
}

func TestNormalize(t *testing.T) {
	ok := []struct{ in, want string }{
		{"example.com", "example.com"},
		{"Https://www.univ-lille.fr", "https://www.univ-lille.fr"},
		{"HTTP://Example.com/path", "http://Example.com/path"},
		{"https://example.com:8443", "https://example.com:8443"},
		{"192.168.1.1", "192.168.1.1"},
		{"http://[::1]:8080", "http://[::1]:8080"},
		{"localhost:3000", "localhost:3000"},
	}
	for _, tt := range ok {
		got, err := Normalize(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("Normalize(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
		}
	}
	bad := []struct {
		in   string
		want error
	}{
		{"ftp://example.com", ErrScheme},
		{"https//www.univ-lille.fr", ErrScheme},
		{"https:/www.univ-lille.fr", ErrScheme},
		{"https://", ErrHost},
		{"https:///path", ErrHost},
		{"exa mple.com", ErrHost},
		{"https://exa!mple.com", ErrHost},
	}
	for _, tt := range bad {
		if _, err := Normalize(tt.in); !errors.Is(err, tt.want) {
			t.Errorf("Normalize(%q) error = %v, want %v", tt.in, err, tt.want)
		}
	}
}
