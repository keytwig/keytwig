package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

func buildCLI(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "keytwig")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cmd := exec.Command("go", "build", "-ldflags=-X main.version=0.1.0-test", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build keytwig: %v\n%s", err, out)
	}
	return bin
}

func runCLI(t *testing.T, bin, home, keytwigHome, stdin string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"USERPROFILE=" + home,
		"KEYTWIG_HOME=" + keytwigHome,
	}
	if tmp := os.Getenv("TMPDIR"); tmp != "" {
		env = append(env, "TMPDIR="+tmp)
	}
	cmd.Env = env
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("exec %v: %v", args, err)
		}
	}
	return string(out), code
}

func TestCLIEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sh-based CLI run test")
	}
	bin := buildCLI(t)
	home := t.TempDir()
	khome := filepath.Join(t.TempDir(), "keytwig-home")

	// version
	out, code := runCLI(t, bin, home, khome, "", "version")
	if code != 0 || strings.TrimSpace(out) != "keytwig 0.1.0-test" {
		t.Fatalf("version: code=%d out=%q", code, out)
	}

	// init --file
	out, code = runCLI(t, bin, home, khome, "", "init", "--file")
	if code != 0 || !strings.Contains(out, "initialized, identity mode: file") {
		t.Fatalf("init: code=%d out=%q", code, out)
	}

	// set API_KEY via stdin
	out, code = runCLI(t, bin, home, khome, "sk_cli_secret_value_123\n", "set", "API_KEY")
	if code != 0 || !strings.Contains(out, "API_KEY added") {
		t.Fatalf("set: code=%d out=%q", code, out)
	}

	// ls --json (no secret value)
	out, code = runCLI(t, bin, home, khome, "", "ls", "--json")
	if code != 0 || !strings.Contains(out, `"API_KEY"`) || strings.Contains(out, "sk_cli_secret_value_123") {
		t.Fatalf("ls: code=%d out=%q", code, out)
	}

	// run -k API_KEY -- sh -c 'echo $API_KEY'
	out, code = runCLI(t, bin, home, khome, "", "run", "-k", "API_KEY", "--", "sh", "-c", "echo $API_KEY")
	if code != 0 || !strings.Contains(out, "‹keytwig:API_KEY›") || strings.Contains(out, "sk_cli_secret_value_123") {
		t.Fatalf("run: code=%d out=%q", code, out)
	}

	// log --json
	out, code = runCLI(t, bin, home, khome, "", "log", "--json")
	if code != 0 {
		t.Fatalf("log: code=%d out=%q", code, out)
	}
	var events []map[string]any
	if err := json.Unmarshal([]byte(out), &events); err != nil || len(events) != 1 {
		t.Fatalf("log json: err=%v out=%q", err, out)
	}
	if events[0]["mode"] != "cli" || events[0]["redactions"] != float64(1) {
		t.Fatalf("unexpected audit event: %+v", events[0])
	}

	// identity export + identity import --file --force
	expFile := filepath.Join(t.TempDir(), "exported.key")
	out, code = runCLI(t, bin, home, khome, "", "identity", "export", "--out", expFile)
	if code != 0 {
		t.Fatalf("identity export: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "identity", "import", expFile, "--file")
	if code == 0 {
		t.Fatalf("expected identity import without --force to fail: %q", out)
	}
	out, code = runCLI(t, bin, home, khome, "", "identity", "import", expFile, "--file", "--force")
	if code != 0 || !strings.Contains(out, "imported identity, mode: file") {
		t.Fatalf("identity import --force: code=%d out=%q", code, out)
	}

	// import .env -> rewrite --apply -> restore --apply
	projDir := filepath.Join(home, "myproj")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	envPath := filepath.Join(projDir, ".env")
	if err := os.WriteFile(envPath, []byte("STRIPE_KEY=sk_live_cli_test_999\nPORT=3000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, code = runCLI(t, bin, home, khome, "", "import", envPath)
	if code != 0 || !strings.Contains(out, "STRIPE_KEY") {
		t.Fatalf("import: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "rewrite", envPath, "--apply")
	if code != 0 || !strings.Contains(out, "keytwig://STRIPE_KEY") {
		t.Fatalf("rewrite: code=%d out=%q", code, out)
	}
	rewritten, _ := os.ReadFile(envPath)
	if strings.Contains(string(rewritten), "sk_live_cli_test_999") || !strings.Contains(string(rewritten), "keytwig://STRIPE_KEY") {
		t.Fatalf("rewritten env unexpected: %s", rewritten)
	}
	out, code = runCLI(t, bin, home, khome, "", "restore", envPath, "--apply")
	if code != 0 {
		t.Fatalf("restore: code=%d out=%q", code, out)
	}
	restored, _ := os.ReadFile(envPath)
	if !strings.Contains(string(restored), "STRIPE_KEY=sk_live_cli_test_999") {
		t.Fatalf("restored env unexpected: %s", restored)
	}

	// doctor
	out, code = runCLI(t, bin, home, khome, "", "doctor")
	if code != 0 || !strings.Contains(out, "[OK]   identity: file") || !strings.Contains(out, "[OK]   config: valid") {
		t.Fatalf("doctor: code=%d out=%q", code, out)
	}

	// set --file, ls [file], run --file-key
	saPath := filepath.Join(t.TempDir(), "sa.json")
	if err := os.WriteFile(saPath, []byte(`{"private_key":"pem-cli-secret-888"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, code = runCLI(t, bin, home, khome, "", "set", "GCP_SA", "--file", saPath)
	if code != 0 || !strings.Contains(out, "GCP_SA added [file]") {
		t.Fatalf("set --file: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "ls")
	if code != 0 || !strings.Contains(out, "GCP_SA [file]") {
		t.Fatalf("ls [file]: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "run", "--file-key", "SA_FILE=GCP_SA", "--", "sh", "-c", "cat \"$SA_FILE\"")
	if code != 0 || !strings.Contains(out, "‹keytwig:GCP_SA›") || strings.Contains(out, "pem-cli-secret-888") {
		t.Fatalf("run --file-key: code=%d out=%q", code, out)
	}

	// hook claude: deny .env, allow .env.example
	out, code = runCLI(t, bin, home, khome, `{"tool_name":"Read","tool_input":{"file_path":".env"}}`, "hook", "claude")
	if code != 0 || !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("hook deny: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, `{"tool_name":"Read","tool_input":{"file_path":".env.example"}}`, "hook", "claude")
	if code != 0 || strings.TrimSpace(out) != "{}" {
		t.Fatalf("hook allow: code=%d out=%q", code, out)
	}

	// http command + config.toml allowed_hosts + doctor expiry checks
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("auth=" + r.Header.Get("Authorization")))
	}))
	defer srv.Close()

	soon := time.Now().Add(5 * 24 * time.Hour).Format("2006-01-02")
	past := time.Now().Add(-5 * 24 * time.Hour).Format("2006-01-02")
	cfgRaw := "[secrets.API_KEY]\nallowed_hosts = [\"127.0.0.1\"]\nexpires = \"" + soon + "\"\n\n[secrets.OLD_KEY]\nexpires = \"" + past + "\"\n"
	if err := os.WriteFile(filepath.Join(khome, "config.toml"), []byte(cfgRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	out, code = runCLI(t, bin, home, khome, "", "http", "GET", srv.URL+"/ok", "-H", "Authorization: Bearer {{API_KEY}}")
	if code != 0 || !strings.Contains(out, "‹keytwig:API_KEY›") || strings.Contains(out, "sk_cli_secret_value_123") {
		t.Fatalf("http: code=%d out=%q", code, out)
	}

	out, code = runCLI(t, bin, home, khome, "", "doctor")
	if code == 0 || !strings.Contains(out, "[WARN] secret API_KEY: expires in") || !strings.Contains(out, "[FAIL] secret OLD_KEY: expired on") {
		t.Fatalf("doctor expiry: code=%d out=%q", code, out)
	}
}

type loginMetaJSON struct {
	Handle      string   `json:"handle"`
	Name        string   `json:"name"`
	Username    string   `json:"username"`
	Origins     []string `json:"origins"`
	HasPassword bool     `json:"has_password"`
	HasTOTP     bool     `json:"has_totp"`
	Fields      []string `json:"fields"`
}

func TestCLILoginCommands(t *testing.T) {
	bin := buildCLI(t)
	home := t.TempDir()
	khome := filepath.Join(t.TempDir(), "keytwig-home")
	if out, code := runCLI(t, bin, home, khome, "", "init", "--file"); code != 0 {
		t.Fatalf("init: code=%d out=%q", code, out)
	}
	parseMeta := func(out string) loginMetaJSON {
		t.Helper()
		var m loginMetaJSON
		if err := json.Unmarshal([]byte(out), &m); err != nil {
			t.Fatalf("parse login meta %q: %v", out, err)
		}
		return m
	}
	assertNoLeak := func(out string, secrets ...string) {
		t.Helper()
		for _, s := range secrets {
			if strings.Contains(out, s) {
				t.Fatalf("secret %q leaked in output %q", s, out)
			}
		}
	}
	const totpSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	secrets := []string{"gh-password-secret-123", "new-password-secret-456", "pin-secret-999", totpSecret}

	// add via --json-stdin (secrets never in argv), safe --json metadata out.
	payload := `{"name":"GitHub","handle":"gh1","username":"alice","password":"gh-password-secret-123","origins":["https://github.com","https://*.example.com"],"totpSecret":"` + totpSecret + `","fields":{"PIN":"pin-secret-999"},"tags":["work"]}`
	out, code := runCLI(t, bin, home, khome, payload+"\n", "login", "add", "--json-stdin", "--json")
	if code != 0 {
		t.Fatalf("login add --json-stdin: code=%d out=%q", code, out)
	}
	assertNoLeak(out, secrets...)
	meta := parseMeta(out)
	if meta.Handle != "gh1" || meta.Name != "GitHub" || meta.Username != "alice" || !meta.HasPassword || !meta.HasTOTP || len(meta.Fields) != 1 || meta.Fields[0] != "PIN" {
		t.Fatalf("add meta: %+v", meta)
	}

	// ls filtering, no values.
	out, code = runCLI(t, bin, home, khome, "", "login", "ls", "--json")
	if code != 0 || !strings.Contains(out, `"gh1"`) {
		t.Fatalf("login ls: code=%d out=%q", code, out)
	}
	assertNoLeak(out, secrets...)
	out, code = runCLI(t, bin, home, khome, "", "login", "ls", "--origin", "https://github.com/login?next=/x")
	if code != 0 || !strings.Contains(out, "gh1") {
		t.Fatalf("login ls --origin match: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "ls", "--origin", "https://evil.example.org")
	if code != 0 || strings.Contains(out, "gh1") {
		t.Fatalf("login ls --origin mismatch: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "ls", "--query", "ALI")
	if code != 0 || !strings.Contains(out, "gh1") {
		t.Fatalf("login ls --query: code=%d out=%q", code, out)
	}

	// totp: "<6-digit code> <remaining>"
	out, code = runCLI(t, bin, home, khome, "", "login", "totp", "gh1")
	if code != 0 {
		t.Fatalf("login totp: code=%d out=%q", code, out)
	}
	assertNoLeak(out, secrets...)
	fields := strings.Fields(out)
	if len(fields) != 2 || !regexp.MustCompile(`^\d{6}$`).MatchString(fields[0]) || !regexp.MustCompile(`^\d+$`).MatchString(fields[1]) {
		t.Fatalf("login totp format: %q", out)
	}

	// update username + password via stdin.
	out, code = runCLI(t, bin, home, khome, "", "login", "update", "gh1", "--username", "bob", "--json")
	if code != 0 || parseMeta(out).Username != "bob" {
		t.Fatalf("login update username: code=%d out=%q", code, out)
	}
	assertNoLeak(out, secrets...)
	out, code = runCLI(t, bin, home, khome, "new-password-secret-456\n", "login", "update", "gh1", "--password-stdin")
	if code != 0 {
		t.Fatalf("login update --password-stdin: code=%d out=%q", code, out)
	}
	assertNoLeak(out, secrets...)

	// resolve: exact raw value on stdout (CombinedOutput) proves no newline/extra text.
	out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "gh1", "--origin", "https://github.com/login?next=/x", "--field", "password")
	if code != 0 || out != "new-password-secret-456" {
		t.Fatalf("resolve password: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "gh1", "--origin", "https://github.com", "--field", "username")
	if code != 0 || out != "bob" {
		t.Fatalf("resolve username: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "gh1", "--origin", "https://github.com", "--field", "field:PIN")
	if code != 0 || out != "pin-secret-999" {
		t.Fatalf("resolve field:PIN: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "gh1", "--origin", "https://github.com", "--field", "totp")
	if code != 0 || !regexp.MustCompile(`^\d{6}$`).MatchString(out) {
		t.Fatalf("resolve totp: code=%d out=%q", code, out)
	}
	// Wildcard subdomain matches; apex and foreign origins fail closed.
	out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "gh1", "--origin", "https://app.example.com/page", "--field", "password")
	if code != 0 || out != "new-password-secret-456" {
		t.Fatalf("resolve wildcard: code=%d out=%q", code, out)
	}
	for _, badOrigin := range []string{"https://example.com", "https://evil.example.org", "http://app.example.com"} {
		out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "gh1", "--origin", badOrigin, "--field", "password")
		if code == 0 || strings.Contains(out, "new-password-secret-456") {
			t.Fatalf("resolve bad origin %s: code=%d out=%q", badOrigin, code, out)
		}
	}

	// --add-origin / --rm-origin.
	out, code = runCLI(t, bin, home, khome, "", "login", "update", "gh1", "--add-origin", "https://app.example.net", "--json")
	if code != 0 || !strings.Contains(out, "https://app.example.net") {
		t.Fatalf("add-origin: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "gh1", "--origin", "https://app.example.net/x", "--field", "username")
	if code != 0 || out != "bob" {
		t.Fatalf("resolve added origin: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "update", "gh1", "--rm-origin", "https://app.example.net")
	if code != 0 {
		t.Fatalf("rm-origin: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "gh1", "--origin", "https://app.example.net/x", "--field", "username")
	if code == 0 {
		t.Fatalf("resolve removed origin should fail: code=%d out=%q", code, out)
	}

	// --field KEY=VALUE / --rm-field.
	out, code = runCLI(t, bin, home, khome, "", "login", "update", "gh1", "--field", "REGION=region-secret-1")
	if code != 0 {
		t.Fatalf("update --field: code=%d out=%q", code, out)
	}
	assertNoLeak(out, "region-secret-1")
	out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "gh1", "--origin", "https://github.com", "--field", "field:REGION")
	if code != 0 || out != "region-secret-1" {
		t.Fatalf("resolve field:REGION: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "update", "gh1", "--rm-field", "REGION")
	if code != 0 {
		t.Fatalf("rm-field: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "gh1", "--origin", "https://github.com", "--field", "field:REGION")
	if code == 0 || strings.Contains(out, "region-secret-1") {
		t.Fatalf("resolve removed field should fail: code=%d out=%q", code, out)
	}

	// run --vault-key masks injected login values.
	if runtime.GOOS != "windows" {
		out, code = runCLI(t, bin, home, khome, "", "run", "--vault-key", "PW=gh1.password", "--", "sh", "-c", "echo $PW")
		if code != 0 || strings.Contains(out, "new-password-secret-456") || !strings.Contains(out, "‹keytwig:") {
			t.Fatalf("run --vault-key: code=%d out=%q", code, out)
		}
	}

	// Agent policy on resolve.
	if err := os.WriteFile(filepath.Join(khome, "config.toml"), []byte("[agents.bot]\ndeny = [\"gh1\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "gh1", "--origin", "https://github.com", "--field", "password", "--agent", "bot")
	if code == 0 || strings.Contains(out, "new-password-secret-456") {
		t.Fatalf("resolve agent deny: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "gh1", "--origin", "https://github.com", "--field", "password", "--agent", "alice")
	if code != 0 || out != "new-password-secret-456" {
		t.Fatalf("resolve allowed agent: code=%d out=%q", code, out)
	}

	// Agent policy on totp (denied before any code is printed) and ls (hidden).
	out, code = runCLI(t, bin, home, khome, "", "login", "totp", "gh1", "--agent", "bot")
	if code == 0 || !strings.Contains(out, "not allowed for agent") {
		t.Fatalf("totp agent deny: code=%d out=%q", code, out)
	}
	assertNoLeak(out, secrets...)
	out, code = runCLI(t, bin, home, khome, "", "login", "totp", "gh1", "--agent", "alice")
	if code != 0 {
		t.Fatalf("totp allowed agent: code=%d out=%q", code, out)
	}
	totpFields := strings.Fields(out)
	if len(totpFields) != 2 || !regexp.MustCompile(`^\d{6}$`).MatchString(totpFields[0]) {
		t.Fatalf("totp allowed agent format: %q", out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "ls", "--agent", "bot")
	if code != 0 || strings.Contains(out, "gh1") {
		t.Fatalf("login ls agent deny should hide gh1: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "ls", "--json", "--agent", "bot")
	if code != 0 || strings.Contains(out, "gh1") {
		t.Fatalf("login ls --json agent deny should hide gh1: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "ls", "--agent", "alice")
	if code != 0 || !strings.Contains(out, "gh1") {
		t.Fatalf("login ls allowed agent should show gh1: code=%d out=%q", code, out)
	}
	// [agents.default] applies even with no agent (ag == ""): login ls
	// must hide gh1 just like totp/resolve/MCP vault_list do.
	if err := os.WriteFile(filepath.Join(khome, "config.toml"), []byte("[agents.default]\ndeny = [\"gh1\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "ls")
	if code != 0 || strings.Contains(out, "gh1") {
		t.Fatalf("login ls default-agent deny should hide gh1: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "ls", "--json")
	if code != 0 || strings.Contains(out, "gh1") {
		t.Fatalf("login ls --json default-agent deny should hide gh1: code=%d out=%q", code, out)
	}
	if err := os.WriteFile(filepath.Join(khome, "config.toml"), []byte("[agents.bot]\ndeny = [\"gh1\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Audit log: browser-fill and totp events, metadata only.
	auditRaw, err := os.ReadFile(filepath.Join(khome, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	assertNoLeak(string(auditRaw), append(secrets, "region-secret-1")...)
	if !strings.Contains(string(auditRaw), `"mode":"browser-fill"`) || !strings.Contains(string(auditRaw), `"mode":"totp"`) {
		t.Fatalf("audit missing browser-fill/totp events:\n%s", auditRaw)
	}

	// --clear-totp removes the secret.
	out, code = runCLI(t, bin, home, khome, "", "login", "update", "gh1", "--clear-totp")
	if code != 0 {
		t.Fatalf("clear-totp: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "totp", "gh1")
	if code == 0 {
		t.Fatalf("totp after clear should fail: code=%d out=%q", code, out)
	}

	// rm.
	out, code = runCLI(t, bin, home, khome, "", "login", "rm", "gh1")
	if code != 0 {
		t.Fatalf("login rm: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "ls", "--json")
	if code != 0 || strings.Contains(out, "gh1") {
		t.Fatalf("ls after rm: code=%d out=%q", code, out)
	}

	// add with --password-stdin, then --field reads the next stdin line.
	out, code = runCLI(t, bin, home, khome, "second-password-777\npin-value-888\n", "login", "add", "Second", "--handle", "sec1", "--username", "carol", "--origin", "https://example.org", "--password-stdin", "--field", "PIN", "--json")
	if code != 0 {
		t.Fatalf("login add --password-stdin --field: code=%d out=%q", code, out)
	}
	assertNoLeak(out, "second-password-777", "pin-value-888")
	m2 := parseMeta(out)
	if m2.Handle != "sec1" || !m2.HasPassword || len(m2.Fields) != 1 || m2.Fields[0] != "PIN" {
		t.Fatalf("second add meta: %+v", m2)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "sec1", "--origin", "https://example.org", "--field", "password")
	if code != 0 || out != "second-password-777" {
		t.Fatalf("resolve sec1 password: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "sec1", "--origin", "https://example.org", "--field", "field:PIN")
	if code != 0 || out != "pin-value-888" {
		t.Fatalf("resolve sec1 PIN: code=%d out=%q", code, out)
	}

	// --field secrets must never be echoed back in errors.
	for _, badField := range []string{"=mySecret123", "PIN:mySecret123"} {
		out, code = runCLI(t, bin, home, khome, "", "login", "update", "sec1", "--field", badField)
		if code == 0 || strings.Contains(out, "mySecret123") {
			t.Fatalf("--field %q: code=%d out=%q (must fail without echoing the secret)", badField, code, out)
		}
	}

	// --json-stdin fields replace instead of merging: omitting PIN drops it,
	// a CLI --field applies on top of the replaced set.
	out, code = runCLI(t, bin, home, khome, `{"fields":{"OTHER":"other-value-999"}}`+"\n", "login", "update", "sec1", "--json-stdin", "--field", "CLI=cli-value-111", "--json")
	if code != 0 {
		t.Fatalf("json-stdin fields replace: code=%d out=%q", code, out)
	}
	assertNoLeak(out, "other-value-999", "cli-value-111", "pin-value-888")
	out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "sec1", "--origin", "https://example.org", "--field", "field:PIN")
	if code == 0 || strings.Contains(out, "pin-value-888") {
		t.Fatalf("omitted PIN should be dropped by fields replace: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "sec1", "--origin", "https://example.org", "--field", "field:OTHER")
	if code != 0 || out != "other-value-999" {
		t.Fatalf("replaced OTHER field: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "sec1", "--origin", "https://example.org", "--field", "field:CLI")
	if code != 0 || out != "cli-value-111" {
		t.Fatalf("CLI --field on top of replace: code=%d out=%q", code, out)
	}
	// {"fields":{}} clears every extra field.
	out, code = runCLI(t, bin, home, khome, `{"fields":{}}`+"\n", "login", "update", "sec1", "--json-stdin")
	if code != 0 {
		t.Fatalf("json-stdin fields clear: code=%d out=%q", code, out)
	}
	for _, gone := range []string{"OTHER", "CLI"} {
		out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "sec1", "--origin", "https://example.org", "--field", "field:"+gone)
		if code == 0 {
			t.Fatalf("field %s should be cleared by {\"fields\":{}}: code=%d out=%q", gone, code, out)
		}
	}

	// Newly supplied origins are normalized before --rm-origin comparison:
	// a messy payload origin is removed by its canonical rm form.
	out, code = runCLI(t, bin, home, khome, `{"origins":["HTTPS://Example.ORG:443/login"]}`+"\n", "login", "update", "sec1", "--json-stdin", "--rm-origin", "https://example.org", "--json")
	if code != 0 {
		t.Fatalf("normalize-before-rm-origin: code=%d out=%q", code, out)
	}
	if strings.Contains(out, "example.org") {
		t.Fatalf("rm-origin should have removed the normalized payload origin: %q", out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "resolve", "--handle", "sec1", "--origin", "https://example.org", "--field", "password")
	if code == 0 || strings.Contains(out, "second-password-777") {
		t.Fatalf("resolve after rm-origin should fail: code=%d out=%q", code, out)
	}
	// Same for --add-origin: a messy added origin normalized before the
	// --rm-origin comparison is removed by its canonical form.
	out, code = runCLI(t, bin, home, khome, "", "login", "update", "sec1", "--add-origin", "HTTPS://New.Example.org:443/x", "--rm-origin", "https://new.example.org", "--json")
	if code != 0 || strings.Contains(out, "new.example.org") {
		t.Fatalf("add+rm same normalized origin should end removed: code=%d out=%q", code, out)
	}

	// Generated handle + invalid origin rejection.
	out, code = runCLI(t, bin, home, khome, "", "login", "add", "Generated", "--origin", "https://example.net", "--json")
	if code != 0 || !regexp.MustCompile(`^vault_[0-9a-f]{12}$`).MatchString(parseMeta(out).Handle) {
		t.Fatalf("generated handle: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "add", "BadOrigin", "--origin", "http://example.com", "--json")
	if code == 0 {
		t.Fatalf("http non-loopback origin accepted: code=%d out=%q", code, out)
	}
	out, code = runCLI(t, bin, home, khome, "", "login", "ls", "--query", "BadOrigin")
	if code != 0 || strings.Contains(out, "BadOrigin") {
		t.Fatalf("invalid login was stored: code=%d out=%q", code, out)
	}
}

func TestParseFieldFlagsDoesNotEchoSecrets(t *testing.T) {
	for _, entry := range []string{"=mySecret123", "PIN:mySecret123", "bad key=mySecret123", "PIN:=mySecret123"} {
		_, err := parseFieldFlags([]string{entry}, bufio.NewReader(strings.NewReader("")), false)
		if err == nil {
			t.Fatalf("parseFieldFlags(%q) accepted", entry)
		}
		if strings.Contains(err.Error(), "mySecret123") {
			t.Fatalf("parseFieldFlags(%q) echoed secret in error: %v", entry, err)
		}
	}
	// Valid entries still parse (prompt path untouched here).
	out, err := parseFieldFlags([]string{"PIN=1234", "REGION=eu-1"}, bufio.NewReader(strings.NewReader("")), false)
	if err != nil || out["PIN"] != "1234" || out["REGION"] != "eu-1" {
		t.Fatalf("valid --field entries: out=%v err=%v", out, err)
	}
}
