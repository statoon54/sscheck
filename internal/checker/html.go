package checker

import (
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/publicsuffix"
)

// scriptTag holds the attributes of a <script> element that SRI looks at.
type scriptTag struct {
	src       string
	integrity string
}

// htmlPage is what sscheck reads from the HTML of a page, parsed once and
// shared by the SRI, CSP and Referrer-Policy rules. Like Observatory's
// retriever (utils/html-parser.js, retriever/utils.js) it keeps only the
// elements it needs; the first of duplicated attributes wins and comments and
// script text are not elements.
type htmlPage struct {
	present      bool        // the page has a body (HTML response read with GET)
	scripts      []scriptTag // every <script>, with or without src
	cspMetas     []string    // <meta http-equiv="Content-Security-Policy" content>
	referrerMeta string      // <meta name="referrer" content>, the last one
}

// parseHTML reads the scripts and the policy meta tags of an HTML document.
func parseHTML(content string) htmlPage {
	page := htmlPage{present: content != ""}
	z := html.NewTokenizer(strings.NewReader(content))
	for {
		switch z.Next() {
		case html.ErrorToken:
			return page // io.EOF, or a read error: keep what was found
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			switch string(name) {
			case "noscript":
				z.NextIsNotRawText() // scripts and metas inside <noscript> are markup, as in a scripting-less parser
			case "script":
				attrs := readAttributes(z, hasAttr)
				page.scripts = append(page.scripts, scriptTag{src: attrs["src"], integrity: attrs["integrity"]})
			case "meta":
				page.readMeta(readAttributes(z, hasAttr))
			}
		}
	}
}

// readAttributes returns the attributes of the current tag, names in lower
// case, the first occurrence of a name winning.
func readAttributes(z *html.Tokenizer, hasAttr bool) map[string]string {
	attrs := map[string]string{}
	for hasAttr {
		var key, val []byte
		key, val, hasAttr = z.TagAttr()
		if _, seen := attrs[string(key)]; !seen {
			attrs[string(key)] = string(val)
		}
	}
	return attrs
}

// readMeta records a CSP meta tag or a referrer meta tag. Observatory treats
// name="referrer" as an http-equiv header, but only on a meta that is not
// itself an http-equiv with content.
func (p *htmlPage) readMeta(attrs map[string]string) {
	equiv, hasEquiv := attrs["http-equiv"]
	content, hasContent := attrs["content"]
	if hasEquiv && hasContent {
		if content != "" && strings.ToLower(strings.TrimSpace(equiv)) == "content-security-policy" {
			p.cspMetas = append(p.cspMetas, content)
		}
		return
	}
	if strings.ToLower(strings.TrimSpace(attrs["name"])) == "referrer" && content != "" {
		p.referrerMeta = content
	}
}

var (
	protocolRelativeSrc = regexp.MustCompile(`^//[^/]`)
	absoluteSrc         = regexp.MustCompile(`^https?://`)
)

// sriGoodness orders the SRI results from best to worst, as upstream's
// `goodness` list does: a script can only make the result worse.
const (
	ruleSRIAllSecure      = "sri-implemented-and-all-scripts-loaded-securely"
	ruleSRIExternalSecure = "sri-implemented-and-external-scripts-loaded-securely"
)

var sriGoodness = []string{
	ruleSRIAllSecure,
	ruleSRIExternalSecure,
	"sri-implemented-but-external-scripts-not-loaded-securely",
	"sri-not-implemented-but-external-scripts-loaded-securely",
	"sri-not-implemented-and-external-scripts-not-loaded-securely",
}

// sriRule returns the Observatory rule ID of the Subresource Integrity test
// (subresource-integrity.js v1.7.2) for the scripts of a page served from
// pageURL; "" means there is nothing to score (no HTML body: not HTML, or not
// read with GET).
//
// A script is "external" when its registrable domain (ICANN public suffixes
// only, as tldts does) differs from the page's, or when it is protocol-relative
// (//host/x.js), which upstream never calls secure. A script is secure when its
// URL is https, or relative on an https page.
func sriRule(page htmlPage, pageURL string) string {
	if !page.present {
		return ""
	}
	pageHost, pageHTTPS := "", false
	if u, err := url.Parse(pageURL); err == nil {
		pageHost, pageHTTPS = u.Hostname(), u.Scheme == schemeHTTPS
	}
	pageDomain := registrableDomain(pageHost)

	result := ""
	foreign := false
	for _, script := range page.scripts {
		if script.src == "" {
			continue
		}
		integrity := script.integrity != ""
		relativeProtocol := protocolRelativeSrc.MatchString(script.src)
		absolute := absoluteSrc.MatchString(script.src)
		relativeOrigin := !relativeProtocol && !absolute

		sameDomain := true
		secureScheme := relativeOrigin && pageHTTPS
		if absolute {
			u, err := url.Parse(script.src)
			if err != nil {
				continue
			}
			sameDomain = registrableDomain(u.Hostname()) == pageDomain
			secureScheme = u.Scheme == schemeHTTPS
		}

		if relativeOrigin || (sameDomain && !relativeProtocol) {
			// Grant the bonus even for SRI on the same origin.
			if integrity && secureScheme && result == "" {
				result = ruleSRIAllSecure
			}
			continue
		}
		foreign = true
		switch {
		case integrity && !secureScheme:
			result = worseSRI(result, "sri-implemented-but-external-scripts-not-loaded-securely")
		case !integrity && secureScheme:
			result = worseSRI(result, "sri-not-implemented-but-external-scripts-loaded-securely")
		case !integrity:
			result = worseSRI(result, "sri-not-implemented-and-external-scripts-not-loaded-securely")
		}
	}

	switch {
	case len(page.scripts) == 0:
		return "sri-not-implemented-but-no-scripts-loaded"
	case result != "":
		return result
	case foreign:
		return ruleSRIExternalSecure
	default:
		return "sri-not-implemented-but-all-scripts-loaded-from-secure-origin"
	}
}

// worseSRI returns next unless the current result is already worse (upstream onlyIfWorse).
func worseSRI(current, next string) string {
	if current == "" || slices.Index(sriGoodness, next) > slices.Index(sriGoodness, current) {
		return next
	}
	return current
}

// registrableDomain returns the domain one label below the ICANN public suffix
// of host, or "" when there is none (an IP address, a bare suffix), as
// tldts' `domain` does. Private suffixes such as github.io are not suffixes.
func registrableDomain(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	suffix, icann := publicsuffix.PublicSuffix(host)
	for !icann && strings.Contains(suffix, ".") {
		_, suffix, _ = strings.Cut(suffix, ".")
		suffix, icann = publicsuffix.PublicSuffix(suffix)
	}
	rest, found := strings.CutSuffix(host, "."+suffix)
	if !found || rest == "" {
		return ""
	}
	if i := strings.LastIndex(rest, "."); i >= 0 {
		rest = rest[i+1:]
	}
	return rest + "." + suffix
}
