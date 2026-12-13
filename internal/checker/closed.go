package checker

import (
	"errors"
	"io"
	"net/url"
	"strings"
	"syscall"
)

// requestError says why a request failed. When the server closed the
// connection without answering, which Go reports as a bare "EOF", it says
// so in words; over HTTPS that is most often a server that does not serve
// HTTPS at all, as neverssl.com, and the message suggests its http://
// address (without user and password). Other errors are Go's own.
func requestError(err error) string {
	if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, syscall.ECONNRESET) {
		return err.Error()
	}
	msg := "the server closed the connection without answering"
	var ue *url.Error
	if errors.As(err, &ue) && strings.HasPrefix(ue.URL, "https://") {
		msg += "; it probably does not serve HTTPS, try " + StripURLCredentials("http://"+strings.TrimPrefix(ue.URL, "https://"))
	}
	return msg
}
