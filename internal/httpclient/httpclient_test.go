package httpclient

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keytwig/keytwig/internal/config"
	"github.com/keytwig/keytwig/internal/vault"
)

func testVault(t *testing.T) *vault.Vault {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("KEYTWIG_RUNTIME_DIR", filepath.Join(dir, "run"))
	p := vault.Paths{
		Identity: filepath.Join(dir, "id.txt"),
		Vault:    filepath.Join(dir, "v.age"),
		Config:   filepath.Join(dir, "config.toml"),
	}
	if _, err := vault.Init(p, vault.ModeFile, nil); err != nil {
		t.Fatal(err)
	}
	v, err := vault.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	v.Set("API_KEY", "sk_http_secret_12345", "test")
	v.Set("DENIED_KEY", "sk_denied_secret_67890", "test")
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestDoAllowedHostAndRedactsResponse(t *testing.T) {
	v := testVault(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("X-Echo", auth)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"got_auth": auth,
			"query":    r.URL.Query().Get("token"),
		})
	}))
	defer srv.Close()

	cfg := config.Config{
		Secrets: map[string]config.SecretPolicy{
			"API_KEY": {AllowedHosts: []string{"127.0.0.1"}},
		},
	}
	resp, err := Do(context.Background(), v, cfg, Request{
		Method:    "POST",
		URL:       srv.URL + "/charge?token={{API_KEY}}",
		Headers:   map[string]string{"Authorization": "Bearer {{API_KEY}}"},
		Body:      `{"key":"{{API_KEY}}"}`,
		Transport: srv.Client().Transport,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if len(resp.Injected) != 1 || resp.Injected[0] != "API_KEY" {
		t.Fatalf("injected = %v", resp.Injected)
	}
	if resp.Redactions < 2 {
		t.Fatalf("expected >=2 redactions (header+body), got %d", resp.Redactions)
	}
	if strings.Contains(resp.Body, "sk_http_secret_12345") || strings.Contains(resp.Headers["X-Echo"], "sk_http_secret_12345") {
		t.Fatalf("secret leaked in response: headers=%v body=%s", resp.Headers, resp.Body)
	}
	if !strings.Contains(resp.Body, "‹keytwig:API_KEY›") {
		t.Fatalf("expected redaction placeholder in body: %s", resp.Body)
	}
}

func TestDoRejectsDisallowedHostAndAgentDeny(t *testing.T) {
	v := testVault(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	// Empty allowed_hosts -> refused
	_, err := Do(context.Background(), v, config.Config{}, Request{
		Method:  "GET",
		URL:     srv.URL + "/test",
		Headers: map[string]string{"Authorization": "Bearer {{API_KEY}}"},
	})
	if err == nil || !strings.Contains(err.Error(), "allowed_hosts") {
		t.Fatalf("expected allowed_hosts error, got %v", err)
	}

	// Agent deny -> refused even if host is allowed
	cfg := config.Config{
		Agents: map[string]config.AgentPolicy{
			"bot": {Deny: []string{"DENIED_*"}},
		},
		Secrets: map[string]config.SecretPolicy{
			"DENIED_KEY": {AllowedHosts: []string{"127.0.0.1"}},
		},
	}
	_, err = Do(context.Background(), v, cfg, Request{
		Method:  "GET",
		URL:     srv.URL + "/test",
		Headers: map[string]string{"X-Key": "{{DENIED_KEY}}"},
		Agent:   "bot",
	})
	if err == nil || !strings.Contains(err.Error(), "not allowed for agent") {
		t.Fatalf("expected agent deny error, got %v", err)
	}
}

func TestDoBlocksCrossHostRedirectWithSecrets(t *testing.T) {
	v := testVault(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
	}))
	defer target.Close()

	// Redirect from 127.0.0.1 to localhost (different hostname)
	localURL := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, localURL, http.StatusFound)
	}))
	defer redirector.Close()

	cfg := config.Config{
		Secrets: map[string]config.SecretPolicy{
			"API_KEY": {AllowedHosts: []string{"127.0.0.1", "localhost"}},
		},
	}
	_, err := Do(context.Background(), v, cfg, Request{
		Method:  "GET",
		URL:     redirector.URL,
		Headers: map[string]string{"Authorization": "Bearer {{API_KEY}}"},
	})
	if err == nil || !strings.Contains(err.Error(), "cross-host redirect") {
		t.Fatalf("expected cross-host redirect error, got %v", err)
	}
}

func TestDoRejectsPlainHTTPNonLocalhost(t *testing.T) {
	v := testVault(t)
	_, err := Do(context.Background(), v, config.Config{}, Request{
		Method: "GET",
		URL:    "http://api.example.com/v1/test",
	})
	if err == nil || !strings.Contains(err.Error(), "plain http is only allowed") {
		t.Fatalf("expected http rejection, got %v", err)
	}
}

type failingRoundTripper struct{}

func (failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("dial failed")
}

func TestDoRedactsSecretsInErrorsAndBasicAuthResponse(t *testing.T) {
	v := testVault(t)
	v.Set("SVC_USER", "alice_svc", "test")
	v.Set("SVC_PASS", "s3cr3t_pass_999", "test")
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}

	cfg := config.Config{
		Secrets: map[string]config.SecretPolicy{
			"API_KEY":  {AllowedHosts: []string{"127.0.0.1"}},
			"SVC_USER": {AllowedHosts: []string{"127.0.0.1"}},
			"SVC_PASS": {AllowedHosts: []string{"127.0.0.1"}},
		},
	}

	// Transport error must redact secret placed in query string (*url.Error).
	_, err := Do(context.Background(), v, cfg, Request{
		Method:    "GET",
		URL:       "http://127.0.0.1:1/v1?api_key={{API_KEY}}",
		Transport: failingRoundTripper{},
	})
	if err == nil {
		t.Fatal("expected error from failing transport")
	}
	if strings.Contains(err.Error(), "sk_http_secret_12345") {
		t.Fatalf("secret leaked in transport error: %v", err)
	}
	if !strings.Contains(err.Error(), "‹keytwig:API_KEY›") {
		t.Fatalf("expected redacted placeholder in error: %v", err)
	}

	// Cross-host / insecure redirect with secret in query must not leak secret.
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/leak?api_key="+r.URL.Query().Get("api_key"), http.StatusFound)
	}))
	defer redirector.Close()
	_, err = Do(context.Background(), v, cfg, Request{
		Method: "GET",
		URL:    redirector.URL + "/start?api_key={{API_KEY}}",
	})
	if err == nil {
		t.Fatal("expected redirect error")
	}
	if strings.Contains(err.Error(), "sk_http_secret_12345") {
		t.Fatalf("secret leaked in redirect error: %v", err)
	}

	// Basic auth pair derived from SVC_USER + SVC_PASS must be redacted in response.
	b64 := base64.StdEncoding.EncodeToString([]byte("alice_svc:s3cr3t_pass_999"))
	echoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("echo Basic " + b64))
	}))
	defer echoSrv.Close()
	resp, err := Do(context.Background(), v, cfg, Request{
		Method: "POST",
		URL:    echoSrv.URL,
		Body:   `{"u":"{{SVC_USER}}","p":"{{SVC_PASS}}"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(resp.Body, b64) {
		t.Fatalf("basic auth token leaked in response: %s", resp.Body)
	}
	if resp.Redactions < 1 {
		t.Fatalf("expected basic auth redaction, got %d", resp.Redactions)
	}
}

const vaultTestTOTPSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

func addVaultLogin(t *testing.T, v *vault.Vault, origins []string) {
	t.Helper()
	if _, err := v.AddLogin(&vault.Login{
		Handle: "gh1", Name: "GitHub", Username: "alice_svc", Password: "gh_password_secret_123",
		Origins: origins, TOTPSecret: vaultTestTOTPSecret,
		Fields: map[string]string{"PIN": "pin_secret_999"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
}

func TestDoVaultPlaceholdersAllowedAndMasked(t *testing.T) {
	v := testVault(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo-Auth", r.Header.Get("Authorization"))
		_, _ = w.Write([]byte("auth=" + r.Header.Get("Authorization") + " totp=" + r.URL.Query().Get("totp") + " pin=" + r.URL.Query().Get("pin")))
	}))
	defer srv.Close()
	addVaultLogin(t, v, []string{srv.URL})

	totpCode, _, err := vault.CurrentTOTP(vaultTestTOTPSecret)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := Do(context.Background(), v, config.Config{}, Request{
		Method:    "GET",
		URL:       srv.URL + "/x?totp={{vault:gh1.totp}}&pin={{vault:gh1.field.PIN}}",
		Headers:   map[string]string{"Authorization": "Basic {{vault:gh1.username}}:{{vault:gh1.password}}"},
		Transport: srv.Client().Transport,
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(resp.Injected, ",")
	for _, want := range []string{"vault:gh1.username", "vault:gh1.password", "vault:gh1.totp", "vault:gh1.field.PIN"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("injected %q missing %s", joined, want)
		}
	}
	if resp.Redactions < 3 {
		t.Fatalf("expected >=3 redactions, got %d", resp.Redactions)
	}
	leak := resp.Body + " " + resp.Headers["X-Echo-Auth"]
	for _, secret := range []string{"gh_password_secret_123", "alice_svc", "pin_secret_999", totpCode} {
		if strings.Contains(leak, secret) {
			t.Fatalf("vault secret %q leaked in response: %s", secret, leak)
		}
	}
}

func TestDoVaultRejectsBadOriginAgentAndHandle(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	password := "gh_password_secret_123"
	newVault := func(origins []string) *vault.Vault {
		v := testVault(t)
		addVaultLogin(t, v, origins)
		return v
	}
	reqFor := func(v *vault.Vault, cfg config.Config, url, agent string) error {
		_, err := Do(context.Background(), v, cfg, Request{
			Method: "GET", URL: url,
			Headers:   map[string]string{"Authorization": "Bearer {{vault:gh1.password}}"},
			Transport: srv.Client().Transport, Agent: agent,
		})
		if err != nil && strings.Contains(err.Error(), password) {
			t.Fatalf("password leaked in error: %v", err)
		}
		return err
	}
	// Origin mismatch (login bound to a different https origin).
	if err := reqFor(newVault([]string{"https://example.com"}), config.Config{}, srv.URL, ""); err == nil || !strings.Contains(err.Error(), "not allowed for origin") {
		t.Fatalf("origin mismatch: err=%v", err)
	}
	// Empty origins fail closed.
	if err := reqFor(newVault(nil), config.Config{}, srv.URL, ""); err == nil || !strings.Contains(err.Error(), "not allowed for origin") {
		t.Fatalf("empty origins: err=%v", err)
	}
	// Scheme mismatch: login allows http on this loopback port, request is https.
	httpOrigin := strings.Replace(srv.URL, "https://", "http://", 1)
	if err := reqFor(newVault([]string{httpOrigin}), config.Config{}, srv.URL, ""); err == nil || !strings.Contains(err.Error(), "not allowed for origin") {
		t.Fatalf("scheme mismatch: err=%v", err)
	}
	// Agent policy deny (by login name) beats a matching origin.
	cfg := config.Config{Agents: map[string]config.AgentPolicy{"bot": {Deny: []string{"GitHub"}}}}
	if err := reqFor(newVault([]string{srv.URL}), cfg, srv.URL, "bot"); err == nil || !strings.Contains(err.Error(), "not allowed for agent") {
		t.Fatalf("agent deny: err=%v", err)
	}
	// Unknown handle.
	v := testVault(t)
	_, err := Do(context.Background(), v, config.Config{}, Request{
		Method: "GET", URL: srv.URL,
		Headers:   map[string]string{"Authorization": "Bearer {{vault:nope.password}}"},
		Transport: srv.Client().Transport,
	})
	if err == nil || !strings.Contains(err.Error(), "login nope not found") {
		t.Fatalf("unknown handle: err=%v", err)
	}
}

func TestDoVaultBlocksRedirectToDifferentOrigin(t *testing.T) {
	v := testVault(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()
	addVaultLogin(t, v, []string{redirector.URL})
	_, err := Do(context.Background(), v, config.Config{}, Request{
		Method:  "GET",
		URL:     redirector.URL,
		Headers: map[string]string{"Authorization": "Bearer {{vault:gh1.password}}"},
	})
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect refusal, got err=%v", err)
	}
	if strings.Contains(err.Error(), "gh_password_secret_123") {
		t.Fatalf("password leaked in redirect error: %v", err)
	}
}

func TestReplaceAllPlaceholdersSinglePass(t *testing.T) {
	envVals := map[string]string{"API_KEY": "env-secret-999"}
	vaultVals := map[string]string{
		"gh1.password":  "{{API_KEY}}",
		"gh1.field.X":   "{{vault:gh1.password}}",
		"gh1.field.PIN": "1234",
	}
	got := replaceAllPlaceholders("a={{vault:gh1.password}} b={{API_KEY}} c={{vault:gh1.field.X}} pin={{vault:gh1.field.PIN}}", envVals, vaultVals)
	want := "a={{API_KEY}} b=env-secret-999 c={{vault:gh1.password}} pin=1234"
	if got != want {
		t.Fatalf("replaceAllPlaceholders = %q want %q", got, want)
	}
}

func TestDoVaultShortPINRedactedRawAndBase64(t *testing.T) {
	v := testVault(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("pin=" + r.URL.Query().Get("pin") + " b64=MTIzNA=="))
	}))
	defer srv.Close()
	if _, err := v.AddLogin(&vault.Login{
		Handle: "pin1", Name: "PinService", Username: "alice", Password: "pw-secret-9999",
		Origins: []string{srv.URL}, Fields: map[string]string{"PIN": "1234"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	resp, err := Do(context.Background(), v, config.Config{}, Request{
		Method: "GET",
		URL:    srv.URL + "/?pin={{vault:pin1.field.PIN}}",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(resp.Body, "1234") || strings.Contains(resp.Body, "MTIzNA==") {
		t.Fatalf("short injected PIN leaked (raw or base64) in body: %s", resp.Body)
	}
	if resp.Redactions < 2 {
		t.Fatalf("expected >=2 redactions (raw+base64), got %d body=%s", resp.Redactions, resp.Body)
	}
}

func TestDoVaultBlocksPortChangeRedirect(t *testing.T) {
	v := testVault(t)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer target.Close()
	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Same host and scheme, different port: origin change.
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()
	addVaultLogin(t, v, []string{redirector.URL})
	_, err := Do(context.Background(), v, config.Config{}, Request{
		Method:    "GET",
		URL:       redirector.URL,
		Headers:   map[string]string{"Authorization": "Bearer {{vault:gh1.password}}"},
		Transport: redirector.Client().Transport,
	})
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected port-change redirect refusal, got err=%v", err)
	}
	if strings.Contains(err.Error(), "gh_password_secret_123") {
		t.Fatalf("password leaked in error: %v", err)
	}
}

func TestDoVaultBlocksLocalhostSchemeDowngradeRedirect(t *testing.T) {
	v := testVault(t)
	var redirector *httptest.Server
	redirector = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// https://localhost:<port> -> http://localhost:<same port>: scheme downgrade.
		target := "http://localhost:" + r.URL.Port()
		if target == "http://localhost:" {
			u := redirector.URL
			target = "http://" + strings.TrimPrefix(strings.Replace(u, "127.0.0.1", "localhost", 1), "https://")
		}
		http.Redirect(w, r, target, http.StatusFound)
	}))
	defer redirector.Close()
	parts := strings.Split(strings.TrimPrefix(redirector.URL, "https://"), ":")
	localhostOrigin := "https://localhost:" + parts[len(parts)-1]
	addVaultLogin(t, v, []string{localhostOrigin})
	transport := redirector.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	_, err := Do(context.Background(), v, config.Config{}, Request{
		Method:    "GET",
		URL:       localhostOrigin,
		Headers:   map[string]string{"Authorization": "Bearer {{vault:gh1.password}}"},
		Transport: transport,
	})
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected scheme-downgrade redirect refusal, got err=%v", err)
	}
	if strings.Contains(err.Error(), "gh_password_secret_123") {
		t.Fatalf("password leaked in error: %v", err)
	}
}
