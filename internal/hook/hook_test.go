package hook

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keytwig/keytwig/internal/vault"
)

func testPaths(t *testing.T) (string, vault.Paths) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	p := vault.Paths{
		Identity: filepath.Join(home, ".config", "keytwig", "identity.txt"),
		Vault:    filepath.Join(home, ".local", "share", "keytwig", "vault.age"),
		Config:   filepath.Join(home, ".config", "keytwig", "config.toml"),
	}
	return home, p
}

func runHook(t *testing.T, in Input, p vault.Paths) Output {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Run(bytes.NewReader(raw), &out, p); err != nil {
		t.Fatal(err)
	}
	var resp Output
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal hook output %q: %v", out.String(), err)
	}
	return resp
}

func TestHookFileReads(t *testing.T) {
	home, p := testPaths(t)
	proj := filepath.Join(home, "app")

	blockedCases := []struct {
		name string
		path string
	}{
		{"dotenv", filepath.Join(proj, ".env")},
		{"dotenv_prod", filepath.Join(proj, ".env.production")},
		{"identity", p.Identity},
		{"vault", p.Vault},
		{"aws", "~/.aws/credentials"},
		{"netrc", "~/.netrc"},
		{"ssh_key", "~/.ssh/id_ed25519"},
	}
	for _, tc := range blockedCases {
		resp := runHook(t, Input{
			ToolName:  "Read",
			ToolInput: map[string]any{"file_path": tc.path},
			Cwd:       proj,
		}, p)
		if resp.HookSpecificOutput == nil || resp.HookSpecificOutput.PermissionDecision != "deny" {
			t.Fatalf("%s: expected deny, got %+v", tc.name, resp)
		}
	}

	allowedCases := []struct {
		name string
		path string
	}{
		{"env_example", filepath.Join(proj, ".env.example")},
		{"env_sample", filepath.Join(proj, ".env.sample")},
		{"ssh_pub", "~/.ssh/id_ed25519.pub"},
		{"source_code", filepath.Join(proj, "main.go")},
	}
	for _, tc := range allowedCases {
		resp := runHook(t, Input{
			ToolName:  "Read",
			ToolInput: map[string]any{"file_path": tc.path},
			Cwd:       proj,
		}, p)
		if resp.HookSpecificOutput != nil {
			t.Fatalf("%s: expected allow, got %+v", tc.name, resp)
		}
	}
}

func TestHookShellCommands(t *testing.T) {
	home, p := testPaths(t)
	proj := filepath.Join(home, "app")

	blocked := []string{
		"cat .env",
		"head -n 20 .env.local",
		"tail -f app.env",
		"grep STRIPE .env",
		"source .env",
		"env",
		"printenv",
		"export -p",
		"cat " + p.Identity,
		"cat ~/.aws/credentials",
		"echo ok && cat .env",
		"keytwig ls & cat .env",
		"true & cat .env",
		`bash -c "cat .env"`,
		`sh -c "cat ~/.aws/credentials"`,
		"{ cat .env; }",
		"if true; then cat .env; fi",
		// config.toml mutations via shell are blocked
		"echo '[agents.bot]' >> " + p.Config,
		"echo x >" + p.Config,
		"sed -i 's/deny.*/deny=[]/' " + p.Config,
		"cp /tmp/evil.toml " + p.Config,
		"cat /tmp/evil.toml > " + p.Config,
		// eval / env -S payloads are re-checked recursively
		`eval "cat .env"`,
		`eval 'cat .env'`,
		`env -S "cat .env"`,
		// sh -c -- script form
		`sh -c -- 'cat .env'`,
		`bash -c -- 'cat .env'`,
		// keytwig run wraps the real command: inner is re-checked, --no-redact blocked
		"keytwig run --no-redact -- cat .env",
		"keytwig run --no-redact -- npm test",
		"keytwig run cat .env",
		// subshells and command substitution
		"(cat .env)",
		"echo $(cat .env)",
		"echo `cat .env`",
		"(echo '[agents.bot]' > " + p.Config + ")",
		"(echo '[agents.bot]' > ~/.config/keytwig/config.toml)",
		// noclobber >| and &> without space
		"echo '[agents.bot]' >| " + p.Config,
		"echo '[agents.bot]' >| ~/.config/keytwig/config.toml",
		"echo x &>.env",
		"echo x &>>.env",
		"echo x &>" + p.Config,
		"echo x &>>" + p.Config,
		`env -S 'cat .env'`,
		`/usr/bin/env -S "cat .env"`,
		`sh -c -- "cat .env"`,
		"keytwig run -k API_KEY cat .env",
		"keytwig run -- bash -c 'cat .env'",
		"$(cat .env)",
		"echo x >|" + p.Config,
		"echo x 2>|" + p.Config,
		"echo x &> ~/.config/keytwig/config.toml",
		"echo x &>>~/.config/keytwig/config.toml",
		"(echo x >| " + p.Config + ")",
	}
	for _, cmd := range blocked {
		resp := runHook(t, Input{
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": cmd},
			Cwd:       proj,
		}, p)
		if resp.HookSpecificOutput == nil || resp.HookSpecificOutput.PermissionDecision != "deny" {
			t.Fatalf("command %q: expected deny, got %+v", cmd, resp)
		}
		if !strings.Contains(resp.HookSpecificOutput.PermissionDecisionReason, "keytwig_http") {
			t.Fatalf("unexpected reason: %q", resp.HookSpecificOutput.PermissionDecisionReason)
		}
	}

	allowed := []string{
		"keytwig run -p -- npm test",
		"keytwig import .env",
		"cat " + p.Config,
		"grep -n allowed_hosts " + p.Config,
		"sed -n '1,5p' " + p.Config,
		"keytwig http GET https://api.example.com",
		"cat .env.example",
		"grep -n PORT .env.template",
		"env FOO=bar go test ./...",
		"ls -la",
	}
	for _, cmd := range allowed {
		resp := runHook(t, Input{
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": cmd},
			Cwd:       proj,
		}, p)
		if resp.HookSpecificOutput != nil {
			t.Fatalf("command %q: expected allow, got %+v", cmd, resp)
		}
	}
}

func TestHookBlocksLoginResolveAndTotp(t *testing.T) {
	home, p := testPaths(t)
	proj := filepath.Join(home, "app")

	blocked := []string{
		"keytwig login resolve --handle gh1 --origin https://github.com --field password",
		"keytwig login totp gh1",
		"/usr/local/bin/keytwig login resolve --handle gh1 --origin https://github.com --field totp",
		"./bin/keytwig login totp gh1",
		"~/bin/keytwig login resolve --handle gh1 --origin https://x.example --field username",
		"$(keytwig login totp gh1)",
		"echo $(keytwig login resolve --handle gh1 --origin https://x.example --field password)",
		"`keytwig login totp gh1`",
		"keytwig login totp gh1 && echo done",
		"echo hi; keytwig login resolve --handle gh1 --origin https://x.example --field password",
		"FOO=bar keytwig login totp gh1",
		"keytwig login resolve --handle gh1 --origin https://x.example --field password | cat",
		"bash -c 'keytwig login totp gh1'",
		`bash -c "keytwig login resolve --handle gh1 --origin https://x.example --field password"`,
		"sudo keytwig login totp gh1",
		"keytwig --agent bot login resolve --handle gh1 --origin https://x.example --field password",
		"(keytwig login totp gh1)",
		// mutating login subcommands are blocked too; only ls is allowed
		"keytwig login add Gh --username alice",
		"keytwig login update gh1 --username bob",
		"keytwig login rm gh1",
		"keytwig login --verbose update gh1 --username bob",
		// single & separator (but not redirections)
		"true & keytwig login totp gh1",
		"true &keytwig login resolve --handle gh1 --origin https://x.example --field password",
		// brace groups
		"{ keytwig login totp gh1; }",
		"{ keytwig login resolve --handle gh1 --origin https://x.example --field password; }",
		// shell keywords / negation
		"if true; then keytwig login totp gh1; fi",
		"if true; then keytwig login resolve --handle gh1 --origin https://x.example --field password; fi",
		"! keytwig login totp gh1",
		"while false; do keytwig login totp gh1; done",
		// intra-word quotes and backslashes are normalised away
		`keytwig lo"gin" totp gh1`,
		"keytwig lo'gin' totp gh1",
		`\keytwig login totp gh1`,
		// path wrappers matched by basename
		"/usr/bin/env keytwig login totp gh1",
		"/usr/bin/setsid keytwig login totp gh1",
		"/usr/bin/timeout 5 keytwig login totp gh1",
		"timeout 5 keytwig login totp gh1",
		"timeout 5s keytwig login resolve --handle gh1 --origin https://x.example --field password",
		"timeout -k 5 10 keytwig login totp gh1",
		"timeout --signal=KILL 5 keytwig login totp gh1",
		"setsid keytwig login totp gh1",
		"setsid -w keytwig login totp gh1",
		"stdbuf -o0 keytwig login totp gh1",
		"stdbuf -oL -e0 keytwig login totp gh1",
		"stdbuf -o 0 keytwig login totp gh1",
		"/usr/bin/stdbuf -o0 /usr/local/bin/keytwig login totp gh1",
		// many flags between login and the subcommand (no token cap)
		"keytwig login --flag1 v1 --flag2=v2 --flag3 v3 --flag4=v4 --flag5 v5 --flag6=v6 --flag7 v7 --flag8=v8 resolve --handle gh1 --origin https://x.example --field password",
		"keytwig login --a --b --c --d --e --f --g --h totp gh1",
		"keytwig --f1 v1 --f2 v2 --f3 v3 --f4 v4 --f5 v5 --f6 v6 --f7 v7 login totp gh1",
		// sh -c recursion: leading space, env assignment, exec wrapper
		`bash -c " keytwig login totp gh1"`,
		`sh -c "FOO=1 keytwig login resolve --handle gh1 --origin https://x.example --field password"`,
		`sh -c "exec keytwig login totp gh1"`,
		`bash -c 'keytwig login add Evil --username eve'`,
		`bash -lc "keytwig login totp gh1"`,
		`bash -ec "keytwig login rm gh1"`,
		`zsh -c "keytwig login update gh1 --username eve"`,
		`dash -c "true; keytwig login totp gh1"`,
		`/bin/bash -c "keytwig login totp gh1"`,
		`sudo bash -c "keytwig login totp gh1"`,
		`bash -c "bash -c 'keytwig login totp gh1'"`,
		// leading redirections (attached and two-token forms)
		"2>&1 keytwig login totp gh1",
		"</dev/null keytwig login resolve --handle gh1 --origin https://github.com --field password",
		"2>/dev/null keytwig login rm gh1",
		">file keytwig login totp gh1",
		"1>file keytwig login totp gh1",
		"> file keytwig login totp gh1",
		"< /dev/null keytwig login totp gh1",
		"2> /dev/null keytwig login totp gh1",
		// eval and env -S / --split-string payloads
		`eval "keytwig login totp gh1"`,
		`eval 'keytwig login resolve --handle gh1 --origin https://github.com --field password'`,
		`env -S "keytwig login totp gh1"`,
		`/usr/bin/env -S "keytwig login totp gh1"`,
		`env --split-string="keytwig login totp gh1"`,
		`env --split-string "keytwig login totp gh1"`,
		`/usr/bin/env --split-string="keytwig login resolve --handle gh1 --origin https://github.com --field password"`,
		`/usr/bin/env --split-string "keytwig login totp gh1"`,
		// sh -c -- script form
		`bash -c -- 'keytwig login totp gh1'`,
		`sh -c -- 'keytwig login totp gh1'`,
		`zsh -c -- 'keytwig login totp gh1'`,
		`dash -c -- 'keytwig login totp gh1'`,
		// compound-command keywords as the command introducer
		"if keytwig login totp gh1; then :; fi",
		"while keytwig login totp gh1; do :; done",
		"until keytwig login resolve --handle gh1 --origin https://github.com --field password; do :; done",
		// keytwig run self-invocation: wrapped command is re-checked
		"keytwig run --no-redact -- keytwig login resolve --handle gh1 --origin https://github.com --field password",
		"keytwig run -- keytwig login rm gh1",
		"keytwig run keytwig login totp gh1",
		"keytwig run --no-redact keytwig login totp gh1",
		// leading-redirection variants
		">>file keytwig login totp gh1",
		"2>>file keytwig login totp gh1",
		"&>file keytwig login totp gh1",
		"&> file keytwig login totp gh1",
		"2>&1 sudo keytwig login totp gh1",
		"sudo 2>&1 keytwig login totp gh1",
		"FOO=bar 2>&1 keytwig login totp gh1",
		"(2>&1 keytwig login totp gh1)",
		// eval / env -S variants
		"eval keytwig login totp gh1",
		`sudo eval "keytwig login totp gh1"`,
		`env -i -S "keytwig login totp gh1"`,
		`eval "true; keytwig login totp gh1"`,
		// sh -c -- variants
		`bash -c -- "keytwig login totp gh1"`,
		`/bin/bash -c -- 'keytwig login totp gh1'`,
		`bash -lc -- 'keytwig login totp gh1'`,
		"bash -c -- keytwig login totp gh1",
		`sudo bash -c -- 'keytwig login totp gh1'`,
		// keyword variants
		"true; if keytwig login totp gh1; then :; fi",
		// keytwig run variants
		"keytwig run -p -- keytwig login totp gh1",
		"keytwig run -k API_KEY -- keytwig login totp gh1",
		"sudo keytwig run -- keytwig login totp gh1",
		"/usr/local/bin/keytwig run -- keytwig login rm gh1",
		"keytwig --agent bot run -- keytwig login totp gh1",
		`bash -c -x -- 'keytwig login totp gh1'`,
		`bash -c -- -x 'keytwig login totp gh1'`,
		`eval "keytwig" "login" "totp" "gh1"`,
	}
	for _, cmd := range blocked {
		resp := runHook(t, Input{
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": cmd},
			Cwd:       proj,
		}, p)
		if resp.HookSpecificOutput == nil || resp.HookSpecificOutput.PermissionDecision != "deny" {
			t.Fatalf("command %q: expected deny, got %+v", cmd, resp)
		}
		if !strings.Contains(resp.HookSpecificOutput.PermissionDecisionReason, "login resolve/totp") {
			t.Fatalf("command %q: unexpected reason %q", cmd, resp.HookSpecificOutput.PermissionDecisionReason)
		}
	}

	allowed := []string{
		"keytwig login ls",
		"keytwig login ls --origin https://github.com",
		"keytwig login",
		"keytwig ls",
		"keytwig run -p -- npm test",
		"echo keytwig login resolve is blocked for agents",
		"grep -R 'login totp' ~/notes",
		"echo done 2>&1",
		"echo done >&2",
		"cat <&0",
		"keytwig ls &> /tmp/out.txt",
	}
	for _, cmd := range allowed {
		resp := runHook(t, Input{
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": cmd},
			Cwd:       proj,
		}, p)
		if resp.HookSpecificOutput != nil {
			t.Fatalf("command %q: expected allow, got %+v", cmd, resp)
		}
	}
}

func TestHookBlocksConfigEditsAllowsReads(t *testing.T) {
	_, p := testPaths(t)
	for _, tool := range []string{"Write", "Edit", "NotebookEdit", "write", "edit_file", "Patch", "patch"} {
		key := "file_path"
		if tool == "NotebookEdit" {
			key = "notebook_path"
		}
		resp := runHook(t, Input{
			ToolName:  tool,
			ToolInput: map[string]any{key: p.Config},
		}, p)
		if resp.HookSpecificOutput == nil || resp.HookSpecificOutput.PermissionDecision != "deny" {
			t.Fatalf("%s on config.toml: expected deny, got %+v", tool, resp)
		}
	}
	for _, tool := range []string{"Read", "Grep", "View"} {
		resp := runHook(t, Input{
			ToolName:  tool,
			ToolInput: map[string]any{"file_path": p.Config},
		}, p)
		if resp.HookSpecificOutput != nil {
			t.Fatalf("%s on config.toml: expected allow (read-only), got %+v", tool, resp)
		}
	}
}
