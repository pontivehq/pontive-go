package serverauth

import (
	"strconv"
	"strings"
)

// Cookie reading and writing on plain header strings, as @pontive/server does
// it. A sealed session outgrows one cookie (browsers cap each at about 4 KB,
// and an access token, a refresh token and a user fit in about 3 to 5), so it
// is split across numbered chunks, name, name.1, name.2, …, joined on read.

const (
	// chunkSize is characters per chunk, leaving room under the ~4096-byte cap
	// for the name and attributes.
	chunkSize = 3500
	// maxChunks bounds the chunks probed when reading or clearing.
	maxChunks = 16
)

// jar is a Cookie request header, parsed: first value wins, order kept.
type jar struct {
	names  []string
	values map[string]string
}

func parseCookies(header string) *jar {
	j := &jar{values: map[string]string{}}
	for _, part := range strings.Split(header, ";") {
		name, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, seen := j.values[name]; seen {
			continue
		}
		j.names = append(j.names, name)
		j.values[name] = strings.TrimSpace(value)
	}
	return j
}

func (j *jar) get(name string) (string, bool) {
	v, ok := j.values[name]
	return v, ok
}

func (j *jar) set(name, value string) {
	if _, ok := j.values[name]; !ok {
		j.names = append(j.names, name)
	}
	j.values[name] = value
}

func (j *jar) del(name string) {
	if _, ok := j.values[name]; !ok {
		return
	}
	delete(j.values, name)
	for i, n := range j.names {
		if n == name {
			j.names = append(j.names[:i], j.names[i+1:]...)
			break
		}
	}
}

// header serialises the jar as a Cookie request header.
func (j *jar) header() string {
	parts := make([]string, 0, len(j.names))
	for _, n := range j.names {
		parts = append(parts, n+"="+j.values[n])
	}
	return strings.Join(parts, "; ")
}

type cookieAttrs struct {
	// maxAge in seconds; 0 deletes the cookie.
	maxAge int
	secure bool
	// sameSiteNone is for a page inside an app builder's preview iframe, where
	// the browser withholds a Lax cookie from every request. Always Secure.
	sameSiteNone bool
}

// serializeCookie is a Set-Cookie value. Always HttpOnly, host-only and
// Path=/, and SameSite=Lax unless attrs say None: Lax is what lets the cookie
// ride the top-level redirect back from the sign-in page, and nothing here is
// ever for script. Never Partitioned: a preview signs in through a popup, a
// top-level window whose cookies are keyed to the app's own site.
func serializeCookie(name, value string, a cookieAttrs) string {
	sameSite := "Lax"
	if a.sameSiteNone {
		sameSite = "None"
	}
	s := name + "=" + value + "; Path=/; HttpOnly; SameSite=" + sameSite + "; Max-Age=" + strconv.Itoa(a.maxAge)
	if a.secure || a.sameSiteNone {
		s += "; Secure"
	}
	return s
}

func chunkName(name string, i int) string {
	if i == 0 {
		return name
	}
	return name + "." + strconv.Itoa(i)
}

// readChunked joins a chunked value; false when its first chunk is absent.
func readChunked(j *jar, name string) (string, bool) {
	first, ok := j.get(name)
	if !ok {
		return "", false
	}
	var b strings.Builder
	b.WriteString(first)
	for i := 1; i < maxChunks; i++ {
		part, ok := j.get(chunkName(name, i))
		if !ok {
			break
		}
		b.WriteString(part)
	}
	return b.String(), true
}

// writeChunked returns the Set-Cookie values that store value in chunks and
// delete any chunk the request carried beyond what it now needs, and updates
// the jar so the new state can be forwarded on the same request.
func writeChunked(j *jar, name, value string, a cookieAttrs) []string {
	count := max(1, (len(value)+chunkSize-1)/chunkSize)
	out := make([]string, 0, count)
	for i := range count {
		chunk := value[i*chunkSize : min(len(value), (i+1)*chunkSize)]
		j.set(chunkName(name, i), chunk)
		out = append(out, serializeCookie(chunkName(name, i), chunk, a))
	}
	gone := a
	gone.maxAge = 0
	for i := count; i < maxChunks; i++ {
		stale := chunkName(name, i)
		if _, ok := j.get(stale); !ok {
			break
		}
		j.del(stale)
		out = append(out, serializeCookie(stale, "", gone))
	}
	return out
}

// clearChunked returns the Set-Cookie values that delete every chunk the
// request carried.
func clearChunked(j *jar, name string, a cookieAttrs) []string {
	var out []string
	a.maxAge = 0
	for i := range maxChunks {
		chunk := chunkName(name, i)
		if _, ok := j.get(chunk); !ok {
			if i > 0 {
				break
			}
			continue
		}
		j.del(chunk)
		out = append(out, serializeCookie(chunk, "", a))
	}
	return out
}
