// Package httpclient executes HTTP requests with vault secret placeholders
// ({{NAME}}) without invoking a shell, enforcing per-secret allowed_hosts and
// cross-host redirect protection, and masking any reflected secrets in output.
package httpclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/keytwig/keytwig/internal/config"
	"github.com/keytwig/keytwig/internal/redact"
	"github.com/keytwig/keytwig/internal/vault"
)

const (
	DefaultTimeout = 30 * time.Second
	MaxTimeout     = 120 * time.Second
	MaxBodyBytes   = 64 * 1024
)

var AllowedMethods = map[string]bool{
	"GET":    true,
	"POST":   true,
	"PUT":    true,
	"PATCH":  true,
	"DELETE": true,
	"HEAD":   true,
}

var placeholderRe = regexp.MustCompile(`\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}`)

// vaultPlaceholderRe matches {{vault:HANDLE.field}} where field is username,
// password, totp or field.KEY (see vault.ParseLoginRef).
var vaultPlaceholderRe = regexp.MustCompile(`\{\{vault:([A-Za-z0-9][A-Za-z0-9._-]*)\}\}`)

// Request describes an HTTP call with optional {{NAME}} secret placeholders.
type Request struct {
	Method    string
	URL       string
	Headers   map[string]string
	Body      string
	Timeout   time.Duration
	Agent     string
	Transport http.RoundTripper // optional, primarily for tests
}

// Response is the masked HTTP response returned to callers.
type Response struct {
	StatusCode int               `json:"status_code"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body"`
	Injected   []string          `json:"injected,omitempty"`
	Redactions int               `json:"redactions"`
}

func isLocalhost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func collectPlaceholders(s string, dst map[string]bool) {
	for _, m := range placeholderRe.FindAllStringSubmatch(s, -1) {
		dst[m[1]] = true
	}
}

func collectVaultPlaceholders(s string, dst map[string]bool) {
	for _, m := range vaultPlaceholderRe.FindAllStringSubmatch(s, -1) {
		dst[m[1]] = true
	}
}

var combinedPlaceholderRe = regexp.MustCompile(`\{\{vault:[A-Za-z0-9][A-Za-z0-9._-]*\}\}|\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}`)

type normalizedOrigin struct {
	scheme   string
	hostname string
	port     string // effective port (scheme default applied)
}

func normalizeOriginOf(u *url.URL) normalizedOrigin {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	port := u.Port()
	if port != "" {
		if n, err := strconv.Atoi(port); err == nil {
			port = strconv.Itoa(n)
		}
	} else if scheme == "https" {
		port = "443"
	} else if scheme == "http" {
		port = "80"
	}
	return normalizedOrigin{scheme: scheme, hostname: host, port: port}
}

func redactStringInjected(s string, secrets, injected map[string]string) (string, int) {
	if s == "" || (len(secrets) == 0 && len(injected) == 0) {
		return s, 0
	}
	var buf bytes.Buffer
	w := redact.NewWithInjected(&buf, secrets, injected)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return buf.String(), w.Count()
}

func replaceAllPlaceholders(s string, envVals, vaultVals map[string]string) string {
	if !strings.Contains(s, "{{") || (len(envVals) == 0 && len(vaultVals) == 0) {
		return s
	}
	// Single pass over the original string: replacement text is never
	// rescanned, so a vault password literally containing {{ENV}} is not
	// double-expanded by the env pass (and vice versa).
	return combinedPlaceholderRe.ReplaceAllStringFunc(s, func(tok string) string {
		if strings.HasPrefix(tok, "{{vault:") {
			inner := tok[len("{{vault:") : len(tok)-2]
			if v, ok := vaultVals[inner]; ok {
				return v
			}
			return tok
		}
		name := tok[2 : len(tok)-2]
		if v, ok := envVals[name]; ok {
			return v
		}
		return tok
	})
}

func redactString(s string, secrets map[string]string) (string, int) {
	if s == "" || len(secrets) == 0 {
		return s, 0
	}
	var buf bytes.Buffer
	w := redact.New(&buf, secrets)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return buf.String(), w.Count()
}

// Do validates the request and secret policies, executes the HTTP request,
// and returns a masked Response.
func Do(ctx context.Context, v *vault.Vault, cfg config.Config, req Request) (*Response, error) {
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = "GET"
	}
	if !AllowedMethods[method] {
		return nil, fmt.Errorf("unsupported HTTP method %q (allowed: GET, POST, PUT, PATCH, DELETE, HEAD)", method)
	}

	rawURL := strings.TrimSpace(req.URL)
	if rawURL == "" {
		return nil, errors.New("url is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	targetHost := u.Hostname()
	if targetHost == "" {
		return nil, errors.New("url must include a host")
	}
	if strings.Contains(targetHost, "{{") || strings.Contains(u.Host, "{{") {
		return nil, errors.New("secret placeholders are not allowed in the URL host")
	}
	switch scheme {
	case "https":
	case "http":
		if !isLocalhost(targetHost) {
			return nil, fmt.Errorf("plain http is only allowed for localhost/127.0.0.1/::1 (got %q); use https", targetHost)
		}
	default:
		return nil, fmt.Errorf("unsupported URL scheme %q (use https)", u.Scheme)
	}
	initialOrigin := normalizeOriginOf(u)

	refs := map[string]bool{}
	collectPlaceholders(rawURL, refs)
	for _, hv := range req.Headers {
		collectPlaceholders(hv, refs)
	}
	collectPlaceholders(req.Body, refs)

	vaultRefs := map[string]bool{}
	collectVaultPlaceholders(rawURL, vaultRefs)
	for _, hv := range req.Headers {
		collectVaultPlaceholders(hv, vaultRefs)
	}
	collectVaultPlaceholders(req.Body, vaultRefs)

	injected := make([]string, 0, len(refs)+len(vaultRefs))
	for name := range refs {
		injected = append(injected, name)
	}
	vaultRefList := make([]string, 0, len(vaultRefs))
	for inner := range vaultRefs {
		vaultRefList = append(vaultRefList, inner)
		injected = append(injected, "vault:"+inner)
	}
	sort.Strings(vaultRefList)
	sort.Strings(injected)

	// Every login secret (passwords, TOTP secrets + live codes, field values)
	// is masked in responses and errors, not just env secrets.
	allSecrets := v.RedactValues()
	injectedSecrets := map[string]string{}
	redactErr := func(err error) error {
		if err == nil {
			return nil
		}
		msg, _ := redactStringInjected(err.Error(), allSecrets, injectedSecrets)
		return errors.New(msg)
	}

	envNames := make([]string, 0, len(refs))
	for name := range refs {
		envNames = append(envNames, name)
	}
	sort.Strings(envNames)
	resolved := make(map[string]string, len(envNames))
	for _, name := range envNames {
		sec, ok := v.Get(name)
		if !ok {
			return nil, fmt.Errorf("secret %s not found (see `keytwig ls`)", name)
		}
		canon := v.Canonical(name)
		allNames := append([]string{canon}, sec.Aliases...)
		if !cfg.Allowed(req.Agent, allNames...) {
			return nil, fmt.Errorf("secret %s is not allowed for agent %q (config.toml [agents])", name, req.Agent)
		}
		if !cfg.HostAllowed(targetHost, allNames...) {
			return nil, fmt.Errorf("secret %s is not allowed for host %q: add [secrets.%s] allowed_hosts = [%q] in config.toml", name, targetHost, canon, strings.ToLower(targetHost))
		}
		resolved[name] = sec.Value
		injectedSecrets[name] = sec.Value
	}

	// --- vault login placeholders: {{vault:HANDLE.field}} ---
	// Origin-bound (fail-closed) and agent-gated, exactly like env secrets
	// but keyed to the login's own origins instead of allowed_hosts.
	resolvedVault := make(map[string]string, len(vaultRefList))
	type vaultLoginRef struct {
		handle  string
		origins []string
	}
	var vaultLogins []vaultLoginRef
	seenVaultHandles := map[string]bool{}
	fieldsByHandle := map[string]map[string]string{}
	for _, inner := range vaultRefList {
		handle, field, err := vault.ParseLoginRef(inner)
		if err != nil {
			return nil, redactErr(err)
		}
		login, ok := v.GetLogin(handle)
		if !ok {
			return nil, redactErr(fmt.Errorf("login %s not found (see `keytwig login ls`)", handle))
		}
		if !cfg.Allowed(req.Agent, handle, login.Name) {
			return nil, redactErr(fmt.Errorf("login %s is not allowed for agent %q (config.toml [agents])", handle, req.Agent))
		}
		if !vault.MatchOrigin(rawURL, login.Origins) {
			return nil, redactErr(fmt.Errorf("login %s is not allowed for origin %s://%s: the target URL must match the login's origins", handle, scheme, targetHost))
		}
		value, err := login.FieldValue(field)
		if err != nil {
			return nil, redactErr(err)
		}
		resolvedVault[inner] = value
		allSecrets["vault:"+inner] = value
		injectedSecrets["vault:"+inner] = value
		if !seenVaultHandles[handle] {
			seenVaultHandles[handle] = true
			vaultLogins = append(vaultLogins, vaultLoginRef{handle: handle, origins: login.Origins})
		}
		if fieldsByHandle[handle] == nil {
			fieldsByHandle[handle] = map[string]string{}
		}
		fieldsByHandle[handle][field] = value
	}
	for handle, fields := range fieldsByHandle {
		if u, okU := fields["username"]; okU {
			if pw, okP := fields["password"]; okP {
				redact.AddBasicAuthPairs(allSecrets, map[string]string{handle + "_USER": u, handle + "_PASSWORD": pw})
			}
		}
	}
	redact.AddBasicAuthPairs(allSecrets, resolved)

	finalURL := replaceAllPlaceholders(rawURL, resolved, resolvedVault)
	parsedFinal, err := url.Parse(finalURL)
	if err != nil {
		return nil, redactErr(fmt.Errorf("invalid url after substitution: %w", err))
	}
	if !strings.EqualFold(parsedFinal.Hostname(), targetHost) || strings.ToLower(parsedFinal.Scheme) != scheme {
		return nil, errors.New("url scheme or host changed after secret substitution")
	}
	if len(injected) > 0 && normalizeOriginOf(parsedFinal) != initialOrigin {
		return nil, errors.New("url origin changed after secret substitution")
	}

	finalBody := replaceAllPlaceholders(req.Body, resolved, resolvedVault)
	var bodyReader io.Reader
	if finalBody != "" {
		bodyReader = strings.NewReader(finalBody)
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if timeout > MaxTimeout {
		timeout = MaxTimeout
	}

	httpReq, err := http.NewRequestWithContext(ctx, method, finalURL, bodyReader)
	if err != nil {
		return nil, redactErr(err)
	}
	for k, hv := range req.Headers {
		httpReq.Header.Set(k, replaceAllPlaceholders(hv, resolved, resolvedVault))
	}

	client := &http.Client{
		Timeout:   timeout,
		Transport: req.Transport,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(injected) > 0 {
				if normalizeOriginOf(r.URL) != initialOrigin {
					return fmt.Errorf("refusing cross-host redirect from %s to %s when secrets are injected", targetHost, r.URL.Host)
				}
				if strings.ToLower(r.URL.Scheme) == "http" && !isLocalhost(r.URL.Hostname()) {
					return fmt.Errorf("refusing insecure redirect to %s://%s when secrets are injected", r.URL.Scheme, r.URL.Host)
				}
			}
			for _, vl := range vaultLogins {
				if !vault.MatchOrigin(r.URL.String(), vl.origins) {
					return fmt.Errorf("refusing redirect to %s://%s: origin does not match login %s origins", strings.ToLower(r.URL.Scheme), r.URL.Host, vl.handle)
				}
			}
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return nil
		},
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, redactErr(err)
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return nil, redactErr(err)
	}
	truncated := false
	if len(rawResp) > MaxBodyBytes {
		rawResp = rawResp[:MaxBodyBytes]
		truncated = true
	}

	redactions := 0

	redactedBody, n := redactStringInjected(string(rawResp), allSecrets, injectedSecrets)
	redactions += n
	if truncated {
		redactedBody += "\n[output truncated]"
	}

	outHeaders := map[string]string{}
	for k, vals := range resp.Header {
		joined := strings.Join(vals, ", ")
		rv, rn := redactStringInjected(joined, allSecrets, injectedSecrets)
		redactions += rn
		outHeaders[k] = rv
	}

	return &Response{
		StatusCode: resp.StatusCode,
		Headers:    outHeaders,
		Body:       redactedBody,
		Injected:   injected,
		Redactions: redactions,
	}, nil
}
