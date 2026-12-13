package checker

import (
	"net"
	"strings"
	"testing"
)

// hangUp listens on a local port and closes every connection at once, as
// neverssl.com does on its HTTPS port. It returns the host:port.
func hangUp(t *testing.T) string {
	t.Helper()
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() }) //nolint:errcheck // test cleanup
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close() //nolint:errcheck // hanging up is the test
		}
	}()
	return l.Addr().String()
}

func TestServerClosingSaysWhy(t *testing.T) {
	host := hangUp(t)
	c := New(&Options{Timeout: 5, Method: "GET"})

	r := c.Check("https://" + host)
	want := "the server closed the connection without answering; it probably does not serve HTTPS, try http://" + host
	if !strings.Contains(r.Error, want) {
		t.Errorf("https error = %q, want it to contain %q", r.Error, want)
	}

	r = c.Check("http://" + host)
	if !strings.Contains(r.Error, "the server closed the connection without answering") || strings.Contains(r.Error, "HTTPS") {
		t.Errorf("http error = %q", r.Error)
	}
	if strings.HasSuffix(r.Error, ": EOF") {
		t.Errorf("http error still ends in a bare EOF: %q", r.Error)
	}
}

func TestClosedHintKeepsOtherErrors(t *testing.T) {
	c := New(&Options{Timeout: 5, Method: "GET"})
	r := c.Check("http://127.0.0.1:1")
	if !strings.Contains(r.Error, "connection refused") || strings.Contains(r.Error, "closed the connection") {
		t.Errorf("refused error = %q", r.Error)
	}
}
