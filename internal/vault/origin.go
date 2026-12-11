package vault

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var originLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

type originParts struct {
	scheme   string
	host     string // display host: example.com, [::1], or *.example.com
	hostname string // lowercased hostname without brackets; for wildcard, the base domain
	port     string // "" when absent or the scheme default
	wildcard bool
	base     string // wildcard base domain ("" when not wildcard)
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func validDomain(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return true
	}
	for _, label := range strings.Split(host, ".") {
		if !originLabelRe.MatchString(label) {
			return false
		}
	}
	return true
}

// parseOrigin parses raw and returns its normalized parts. Path, query and
// fragment are discarded. allowWildcard permits a leading "*." host label.
func parseOrigin(raw string, allowWildcard bool) (originParts, error) {
	var p originParts
	s := strings.TrimSpace(raw)
	if s == "" {
		return p, fmt.Errorf("origin is empty")
	}
	u, err := url.Parse(s)
	if err != nil {
		return p, fmt.Errorf("invalid origin")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return p, fmt.Errorf("origin scheme must be https (or http for loopback)")
	}
	if u.User != nil {
		return p, fmt.Errorf("origin must not contain userinfo")
	}
	hostname := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if hostname == "" {
		return p, fmt.Errorf("origin must include a host")
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return p, fmt.Errorf("origin has an invalid port")
		}
		port = strconv.Itoa(n) // canonicalize: :0443 becomes :443
	}
	// Strip default ports so https://example.com and https://example.com:443 compare equal.
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if scheme == "http" && (strings.Contains(hostname, "*") || !isLoopbackHost(hostname)) {
		return p, fmt.Errorf("plain http origins are only allowed for loopback hosts; use https")
	}
	p.scheme = scheme
	p.port = port

	if strings.Contains(hostname, "*") {
		if !allowWildcard || !strings.HasPrefix(hostname, "*.") || strings.Count(hostname, "*") != 1 {
			return p, fmt.Errorf("wildcard is only allowed as a leading \"*.\" host label")
		}
		base := hostname[2:]
		if !validDomain(base) || net.ParseIP(base) != nil || !strings.Contains(base, ".") {
			return p, fmt.Errorf("wildcard origin must be like https://*.example.com")
		}
		p.wildcard = true
		p.base = base
		p.hostname = base
		p.host = "*." + base
		return p, nil
	}
	if ip := net.ParseIP(hostname); ip != nil {
		canon := ip.String()
		p.hostname = canon
		if strings.Contains(canon, ":") {
			p.host = "[" + canon + "]"
		} else {
			p.host = canon
		}
		return p, nil
	}
	if !validDomain(hostname) {
		return p, fmt.Errorf("origin host is invalid")
	}
	p.hostname = hostname
	p.host = hostname
	return p, nil
}

func (p originParts) String() string {
	s := p.scheme + "://" + p.host
	if p.port != "" {
		s += ":" + p.port
	}
	return s
}

// NormalizeOrigin validates raw as an allowed origin and returns its canonical
// scheme://host[:port] form (lowercase, default ports stripped, path/query/
// fragment stripped). https is required unless the host is loopback
// (localhost, 127.0.0.1, [::1]). A wildcard subdomain (*.example.com) is allowed.
func NormalizeOrigin(raw string) (string, error) {
	p, err := parseOrigin(raw, true)
	if err != nil {
		return "", err
	}
	return p.String(), nil
}

// MatchOrigin reports whether rawURL's origin matches any of allowed. It is
// fail-closed: empty allowed, an unparsable URL, or a scheme/port mismatch
// never match. A wildcard https://*.example.com matches any subdomain of
// example.com (never the apex itself, never a different scheme or port).
func MatchOrigin(rawURL string, allowed []string) bool {
	if len(allowed) == 0 {
		return false
	}
	page, err := parseOrigin(rawURL, false)
	if err != nil {
		return false
	}
	for _, a := range allowed {
		ap, err := parseOrigin(a, true)
		if err != nil {
			continue
		}
		if ap.scheme != page.scheme || ap.port != page.port {
			continue
		}
		if ap.wildcard {
			if net.ParseIP(page.hostname) != nil {
				continue
			}
			suffix := "." + ap.base
			if len(page.hostname) > len(suffix) && strings.HasSuffix(page.hostname, suffix) {
				return true
			}
			continue
		}
		if ap.hostname == page.hostname {
			return true
		}
	}
	return false
}
