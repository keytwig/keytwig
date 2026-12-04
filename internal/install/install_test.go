package install

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestInstallAllDetectedIdempotentAndUninstall(t *testing.T) {
	home := t.TempDir()
	fakeBin := filepath.Join(home, "keytwig-bin")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	os.MkdirAll(filepath.Join(home, ".claude"), 0o700)
	os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{"mcpServers":{"other":{"command":"x"}},"keep":1}`), 0o600)
	os.MkdirAll(filepath.Join(home, ".codex"), 0o700)
	os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte("model = \"x\"\n"), 0o600)
	os.MkdirAll(filepath.Join(home, ".hermes"), 0o700)
	os.WriteFile(filepath.Join(home, ".hermes", "config.yaml"), []byte("model: x\nmcp_servers:\n  memtwig:\n    command: m\n"), 0o600)
	os.MkdirAll(filepath.Join(home, ".codeium", "windsurf"), 0o700)

	res, err := Install("all", fakeBin, home, false)
	if err != nil || len(res) != 4 {
		t.Fatalf("%v %+v", err, res)
	}
	claude, _ := os.ReadFile(filepath.Join(home, ".claude.json"))
	if !strings.Contains(string(claude), `"keytwig"`) || !strings.Contains(string(claude), `"other"`) || !strings.Contains(string(claude), `"keep"`) {
		t.Fatalf("claude: %s", claude)
	}
	codex, _ := os.ReadFile(filepath.Join(home, ".codex", "config.toml"))
	if !strings.Contains(string(codex), `args = ["mcp", "--agent", "codex"]`) {
		t.Fatalf("codex: %s", codex)
	}
	hermes, _ := os.ReadFile(filepath.Join(home, ".hermes", "config.yaml"))
	if !strings.Contains(string(hermes), "  keytwig:\n") || !strings.Contains(string(hermes), "  memtwig:") {
		t.Fatalf("hermes: %s", hermes)
	}
	claudeSettings, _ := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	if !strings.Contains(string(claudeSettings), "PreToolUse") || !strings.Contains(string(claudeSettings), "hook claude") {
		t.Fatalf("claude settings hook missing: %s", claudeSettings)
	}
	windsurf, _ := os.ReadFile(filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"))
	if !strings.Contains(string(windsurf), `"keytwig"`) {
		t.Fatalf("windsurf: %s", windsurf)
	}
	if _, err := os.Stat(filepath.Join(home, ".claude.json.keytwig.bak")); err != nil {
		t.Fatal("no backup")
	}

	// Second install is idempotent.
	res, _ = Install("all", fakeBin, home, false)
	for _, r := range res {
		if r.Changed {
			t.Fatalf("second install changed %s", r.Harness)
		}
	}

	// Check reports all 4 healthy.
	checks := Check(home)
	if len(checks) != 4 {
		t.Fatalf("check len = %d, want 4: %+v", len(checks), checks)
	}
	for _, c := range checks {
		if !c.OK {
			t.Fatalf("expected OK check for %s: %+v", c.Harness, c)
		}
	}

	// Missing binary is flagged by Check.
	if err := os.Remove(fakeBin); err != nil {
		t.Fatal(err)
	}
	checks = Check(home)
	for _, c := range checks {
		if c.OK {
			t.Fatalf("expected non-OK check when binary missing for %s", c.Harness)
		}
	}

	// Dry-run uninstall does not modify files.
	dryRes, err := Uninstall("all", home, true)
	if err != nil || len(dryRes) != 4 {
		t.Fatalf("dry uninstall: %v %+v", err, dryRes)
	}
	if checks := Check(home); len(checks) != 4 {
		t.Fatalf("dry uninstall mutated configs: %+v", checks)
	}

	// Real uninstall removes keytwig while keeping other servers/keys.
	unRes, err := Uninstall("all", home, false)
	if err != nil || len(unRes) != 4 {
		t.Fatalf("uninstall: %v %+v", err, unRes)
	}
	if checks := Check(home); len(checks) != 0 {
		t.Fatalf("expected 0 configured after uninstall, got %+v", checks)
	}
	claudeAfter, _ := os.ReadFile(filepath.Join(home, ".claude.json"))
	if strings.Contains(string(claudeAfter), `"keytwig"`) || !strings.Contains(string(claudeAfter), `"other"`) || !strings.Contains(string(claudeAfter), `"keep"`) {
		t.Fatalf("claude after uninstall: %s", claudeAfter)
	}
	codexAfter, _ := os.ReadFile(filepath.Join(home, ".codex", "config.toml"))
	if strings.Contains(string(codexAfter), "keytwig") || !strings.Contains(string(codexAfter), `model = "x"`) {
		t.Fatalf("codex after uninstall: %s", codexAfter)
	}
	hermesAfter, _ := os.ReadFile(filepath.Join(home, ".hermes", "config.yaml"))
	if strings.Contains(string(hermesAfter), "keytwig") || !strings.Contains(string(hermesAfter), "memtwig") {
		t.Fatalf("hermes after uninstall: %s", hermesAfter)
	}
	claudeSettingsAfter, _ := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	if strings.Contains(string(claudeSettingsAfter), "hook claude") {
		t.Fatalf("claude hook not removed: %s", claudeSettingsAfter)
	}
}

func TestInstallNoHooksOption(t *testing.T) {
	home := t.TempDir()
	fakeBin := filepath.Join(home, "keytwig")
	_ = os.WriteFile(fakeBin, []byte("#!/bin/sh\n"), 0o755)
	os.MkdirAll(filepath.Join(home, ".claude"), 0o700)

	if _, err := InstallWithOptions("claude", fakeBin, home, Options{WithHooks: false}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".claude", "settings.json")); !os.IsNotExist(err) {
		t.Fatalf("expected no settings.json when WithHooks=false, stat err=%v", err)
	}
}

func fakeKeytwig(t *testing.T, home string) string {
	t.Helper()
	bin := filepath.Join(home, "keytwig-bin")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestInstallOpencode(t *testing.T) {
	home := t.TempDir()
	fakeBin := fakeKeytwig(t, home)
	cfg := filepath.Join(home, ".config", "opencode", "opencode.json")
	if err := os.MkdirAll(filepath.Dir(cfg), 0o700); err != nil {
		t.Fatal(err)
	}
	existing := `{"$schema":"https://opencode.ai/config.json","model":"x/y","mcp":{"servers":{"other":{"type":"local","command":["x"]}}}}`
	if err := os.WriteFile(cfg, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Install("opencode", fakeBin, home, false)
	if err != nil || len(res) != 1 || !res[0].Changed {
		t.Fatalf("%v %+v", err, res)
	}
	raw, _ := os.ReadFile(cfg)
	var data struct {
		Model string `json:"model"`
		MCP   struct {
			Servers map[string]struct {
				Type    string   `json:"type"`
				Command []string `json:"command"`
			} `json:"servers"`
		} `json:"mcp"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	k, ok := data.MCP.Servers["keytwig"]
	if !ok || k.Type != "local" || !reflect.DeepEqual(k.Command, []string{fakeBin, "mcp", "--agent", "opencode"}) {
		t.Fatalf("keytwig entry: %s", raw)
	}
	if _, ok := data.MCP.Servers["other"]; !ok || data.Model != "x/y" {
		t.Fatalf("existing settings lost: %s", raw)
	}
	if _, err := os.Stat(cfg + ".keytwig.bak"); err != nil {
		t.Fatal("no backup")
	}

	// Second install is idempotent.
	res, _ = Install("opencode", fakeBin, home, false)
	if len(res) != 1 || res[0].Changed || res[0].Note != "already configured" {
		t.Fatalf("second install: %+v", res)
	}

	checks := Check(home)
	if len(checks) != 1 || checks[0].Harness != "opencode" || !checks[0].OK {
		t.Fatalf("check: %+v", checks)
	}

	// Dry-run uninstall leaves the file alone, the real one keeps the other server.
	if _, err := Uninstall("opencode", home, true); err != nil {
		t.Fatal(err)
	}
	if checks := Check(home); len(checks) != 1 {
		t.Fatalf("dry uninstall mutated the config: %+v", checks)
	}
	if _, err := Uninstall("opencode", home, false); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(cfg)
	if strings.Contains(string(raw), "keytwig") || !strings.Contains(string(raw), `"other"`) || !strings.Contains(string(raw), `"x/y"`) {
		t.Fatalf("after uninstall: %s", raw)
	}
	if checks := Check(home); len(checks) != 0 {
		t.Fatalf("expected 0 configured after uninstall, got %+v", checks)
	}
}

func TestInstallAllDetectsOpencodeAndCreatesConfig(t *testing.T) {
	home := t.TempDir()
	fakeBin := fakeKeytwig(t, home)
	if err := os.MkdirAll(filepath.Join(home, ".config", "opencode"), 0o700); err != nil {
		t.Fatal(err)
	}

	res, err := Install("all", fakeBin, home, false)
	if err != nil || len(res) != 1 || res[0].Harness != "opencode" || !res[0].Changed {
		t.Fatalf("%v %+v", err, res)
	}
	raw, err := os.ReadFile(filepath.Join(home, ".config", "opencode", "opencode.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"--agent"`) || !strings.Contains(string(raw), `"opencode"`) {
		t.Fatalf("created config: %s", raw)
	}

	// Not installed: "all" reports nothing and uninstall is a no-op.
	empty := t.TempDir()
	res, err = Install("all", fakeBin, empty, false)
	if err != nil || len(res) != 0 {
		t.Fatalf("%v %+v", err, res)
	}
	res, err = Uninstall("all", empty, false)
	if err != nil || len(res) != 0 {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestOpencodeJSONCIsReadButNeverRewritten(t *testing.T) {
	home := t.TempDir()
	fakeBin := fakeKeytwig(t, home)
	dir := filepath.Join(home, ".config", "opencode")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	jsonc := filepath.Join(dir, "opencode.jsonc")
	without := []byte("{\n  // keep me\n  \"mcp\": { \"servers\": { \"other\": { \"type\": \"local\", \"command\": [\"x\"] } } },\n}\n")
	if err := os.WriteFile(jsonc, without, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Install("opencode", fakeBin, home, false); err == nil {
		t.Fatal("expected an error instead of rewriting a JSONC config")
	}
	if _, err := os.Stat(filepath.Join(dir, "opencode.json")); !os.IsNotExist(err) {
		t.Fatal("opencode.json must not be created next to opencode.jsonc")
	}
	if after, _ := os.ReadFile(jsonc); !bytes.Equal(after, without) {
		t.Fatalf("jsonc modified: %s", after)
	}

	// A hand-written entry is still seen by install, doctor, and uninstall.
	bin, err := json.Marshal(fakeBin) // JSON string literal, so Windows backslashes stay escaped
	if err != nil {
		t.Fatal(err)
	}
	with := []byte("{\n  // keep me\n  \"mcp\": { \"servers\": { \"keytwig\": { \"type\": \"local\", \"command\": [" + string(bin) + ", \"mcp\"] } } },\n}\n")
	if err := os.WriteFile(jsonc, with, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Install("opencode", fakeBin, home, false)
	if err != nil || len(res) != 1 || res[0].Changed || res[0].Note != "already configured" {
		t.Fatalf("install with a manual entry: %v %+v", err, res)
	}
	checks := Check(home)
	if len(checks) != 1 || checks[0].Harness != "opencode" || !checks[0].OK {
		t.Fatalf("check: %+v", checks)
	}
	if _, err := Uninstall("opencode", home, false); err == nil {
		t.Fatal("expected an error instead of rewriting a JSONC config")
	}
	if after, _ := os.ReadFile(jsonc); !bytes.Equal(after, with) {
		t.Fatalf("jsonc modified by uninstall: %s", after)
	}
}

func TestOpencodeDirHonorsXDGForTheRealHome(t *testing.T) {
	home := t.TempDir()
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)

	if got, want := opencodeDir(home), filepath.Join(home, ".config", "opencode"); got != want {
		t.Fatalf("explicit home: got %s, want %s", got, want)
	}
	real, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home directory")
	}
	if got, want := opencodeDir(real), filepath.Join(xdg, "opencode"); got != want {
		t.Fatalf("real home: got %s, want %s", got, want)
	}
}

func TestStripJSONC(t *testing.T) {
	cases := []struct{ in, want string }{
		{`{"a":"http://x//y","b":1}`, `{"a":"http://x//y","b":1}`},
		{"{\n// c\n\"a\":1, // trailing\n}", `{"a":1}`},
		{`{"a":[1,2,], /* b */ "c":{"d":null,}}`, `{"a":[1,2],"c":{"d":null}}`},
		{`{"a":"/* not a comment */","b":"quote \" // still a string"}`, `{"a":"/* not a comment */","b":"quote \" // still a string"}`},
	}
	for _, c := range cases {
		var got, want any
		if err := json.Unmarshal(stripJSONC([]byte(c.in)), &got); err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if err := json.Unmarshal([]byte(c.want), &want); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: got %v, want %v", c.in, got, want)
		}
	}
}
