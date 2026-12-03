// Package urlx holds the URL helpers the SDK's packages share, spelled as
// the WHATWG URL standard (and so the TypeScript SDK) spells them.
package urlx

import (
	"net/url"
	"strings"
)

// Origin is u's origin, as URL.origin is: the scheme and host in lower case,
// without a default port.
func Origin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Host)
	if (scheme == "https" && strings.HasSuffix(host, ":443")) || (scheme == "http" && strings.HasSuffix(host, ":80")) {
		host = host[:strings.LastIndex(host, ":")]
	}
	return scheme + "://" + host
}

// ParseAbsolute parses an absolute http(s) URL, or reports false.
func ParseAbsolute(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, false
	}
	if s := strings.ToLower(u.Scheme); s != "http" && s != "https" {
		return nil, false
	}
	return u, true
}

// TrimSlash drops trailing slashes.
func TrimSlash(s string) string {
	return strings.TrimRight(s, "/")
}
