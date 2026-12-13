package checker

import (
	"regexp"
	"strings"
)

// userinfoInText is the user and password of an address inside a text,
// such as an error that quotes the address: what lies between "scheme://"
// and an "@" before the host ends.
var userinfoInText = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^/?#\s"'@]*@`)

// MaskURL hides the user and password of an address, which a target may
// carry for HTTP authentication: "https://alice:secret@example.com/x" shows
// as "https://***@example.com/x", with or without a scheme. Everything
// else is kept, so that the address stays recognizable.
func MaskURL(s string) string {
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok {
		scheme, rest = "", s
	}
	at := userinfoEnd(rest)
	if at < 0 {
		return s
	}
	if ok {
		scheme += "://"
	}
	return scheme + "***" + rest[at:]
}

// MaskText hides the user and password of every address in a text, as
// MaskURL does.
func MaskText(s string) string {
	return userinfoInText.ReplaceAllString(s, "${1}***@")
}

// StripURLCredentials removes the user and password of an address, masked
// or not: the address to open in a browser.
func StripURLCredentials(s string) string {
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok {
		scheme, rest = "", s
	}
	at := userinfoEnd(rest)
	if at < 0 {
		return s
	}
	if ok {
		scheme += "://"
	}
	return scheme + rest[at+1:]
}

// userinfoEnd is the index of the "@" that ends the user and password at
// the start of an address after its scheme, or -1 when there is none: an
// "@" in the path, the query or the fragment does not count.
func userinfoEnd(rest string) int {
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	return strings.LastIndex(rest[:end], "@")
}
