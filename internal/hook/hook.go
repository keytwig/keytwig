// Package hook implements a PreToolUse secret guard for AI agent harnesses
// (Claude Code, Cursor) to block direct reads of .env files, vault files,
// credential files, and raw environment dumps.
package hook

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/keytwig/keytwig/internal/scan"
	"github.com/keytwig/keytwig/internal/vault"
)

// Input is the PreToolUse payload sent on stdin by Claude Code / Cursor.
type Input struct {
	ToolName  string         `json:"tool_name"`
	ToolInput map[string]any `json:"tool_input"`
	Cwd       string         `json:"cwd"`
}

type hookSpecificOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason"`
}

// Output is the PreToolUse response written to stdout.
type Output struct {
	HookSpecificOutput *hookSpecificOutput `json:"hookSpecificOutput,omitempty"`
}

var fileTools = map[string]bool{
	"read": true, "view": true, "grep": true, "glob": true,
	"edit": true, "write": true, "cat": true, "notebookedit": true,
	"read_file": true, "view_file": true, "grep_search": true, "list_dir": true,
	"edit_file": true, "write_file": true, "apply_patch": true, "create_file": true,
	"patch": true,
}

var mutatingFileTools = map[string]bool{
	"edit": true, "write": true, "notebookedit": true,
	"edit_file": true, "write_file": true, "apply_patch": true,
	"patch": true, "create_file": true,
}

var shellTools = map[string]bool{
	"bash": true, "shell": true, "run_command": true, "execute": true, "terminal": true,
}

var (
	// Kept for compatibility; splitting itself is done by splitShellSegments,
	// which (unlike a regexp) can honour escapes and >& / <& / &> redirections.
	shellSplitRe        = regexp.MustCompile(`\s*(?:&&|\|\||[;|\n\r]|&|\{|\})\s*`)
	loginSegmentSplitRe = regexp.MustCompile("(?:&&|\\|\\||[;|\\n\\r]|\\$\\(|`|\\(|&|\\{|\\})")
	envDumpRe           = regexp.MustCompile(`^(?:env(?:\s+(?:-[0iu]|--null))*\s*(?:$|[<>])|printenv(?:\s|$)|(?:export|declare)\s+-[px]+)`)
)

// Run reads a PreToolUse JSON payload from r, evaluates it against p, and writes
// the JSON decision to w.
func Run(r io.Reader, w io.Writer, p vault.Paths) error {
	raw, err := io.ReadAll(io.LimitReader(r, 1<<20))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		_, err := io.WriteString(w, "{}\n")
		return err
	}
	var in Input
	if err := json.Unmarshal(raw, &in); err != nil {
		// Malformed hook input: fail open so normal tools don't wedge.
		_, werr := io.WriteString(w, "{}\n")
		return werr
	}
	blocked, reason := Evaluate(in, p)
	var out Output
	if blocked {
		out.HookSpecificOutput = &hookSpecificOutput{
			HookEventName:      "PreToolUse",
			PermissionDecision: "deny",
			PermissionDecisionReason: fmt.Sprintf(
				"keytwig blocked direct access to %s. Use keytwig_run (project=true) or keytwig_http so secret values never enter model context.",
				reason,
			),
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// Evaluate checks whether the tool invocation tries to read secret files or dump env directly.
func Evaluate(in Input, p vault.Paths) (bool, string) {
	tool := strings.ToLower(strings.TrimSpace(in.ToolName))
	if fileTools[tool] {
		blockConfig := mutatingFileTools[tool]
		for _, k := range []string{"file_path", "path", "target_file", "notebook_path"} {
			if raw, ok := in.ToolInput[k].(string); ok && strings.TrimSpace(raw) != "" {
				if reason := checkPathWithConfig(raw, in.Cwd, p, blockConfig); reason != "" {
					return true, reason
				}
			}
		}
		return false, ""
	}
	if shellTools[tool] {
		for _, k := range []string{"command", "cmd"} {
			if cmd, ok := in.ToolInput[k].(string); ok && strings.TrimSpace(cmd) != "" {
				if reason := checkShellCommand(cmd, in.Cwd, p); reason != "" {
					return true, reason
				}
			}
		}
	}
	return false, ""
}

func expandPath(raw, cwd string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.Trim(raw, `"'`)
	if raw == "" {
		return ""
	}
	if raw == "~" || strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		if h, err := os.UserHomeDir(); err == nil {
			if raw == "~" {
				raw = h
			} else {
				raw = filepath.Join(h, raw[2:])
			}
		}
	} else if !filepath.IsAbs(raw) && cwd != "" {
		raw = filepath.Join(cwd, raw)
	}
	return filepath.Clean(raw)
}

func checkPath(raw, cwd string, p vault.Paths) string {
	return checkPathWithConfig(raw, cwd, p, true)
}

func isKeytwigConfigPath(cleaned string, p vault.Paths) bool {
	if p.Config != "" && samePath(cleaned, p.Config) {
		return true
	}
	return filepath.Base(cleaned) == "config.toml" && strings.Contains(strings.ToLower(filepath.ToSlash(cleaned)), "/keytwig/")
}

// checkPathWithConfig is checkPath with explicit config protection: the
// config file is not secret, so read-only access is allowed, but writes/
// edits (blockConfig) are denied so agents cannot weaken policies.
func checkPathWithConfig(raw, cwd string, p vault.Paths, blockConfig bool) string {
	cleaned := expandPath(raw, cwd)
	if cleaned == "" {
		return ""
	}
	base := filepath.Base(cleaned)
	if p.Identity != "" && samePath(cleaned, p.Identity) {
		return "keytwig identity file (" + base + ")"
	}
	if p.Vault != "" && samePath(cleaned, p.Vault) {
		return "keytwig vault file (" + base + ")"
	}
	if blockConfig && isKeytwigConfigPath(cleaned, p) {
		return "keytwig config file (" + base + ")"
	}
	if base == "vault.age" || (base == "identity.txt" && strings.Contains(strings.ToLower(filepath.ToSlash(cleaned)), "/keytwig/")) {
		return "keytwig vault/identity (" + base + ")"
	}
	if scan.IsEnvName(base) {
		return "env file (" + base + ")"
	}
	if kind := scan.ClassifyTool(cleaned); kind != "" {
		return kind + " credential file (" + base + ")"
	}
	return ""
}

func cleanShellTok(tok string) string {
	tok = strings.TrimSpace(tok)
	var b strings.Builder
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if c == '\\' && i+1 < len(tok) {
			i++
			b.WriteByte(tok[i])
			continue
		}
		if c == '"' || c == '\'' {
			continue
		}
		b.WriteByte(c)
	}
	s := strings.TrimSpace(b.String())
	return strings.Trim(s, "\"'`$();|&<>")
}

func isKeytwigTok(tok string) bool {
	c := cleanShellTok(tok)
	if c == "" {
		return false
	}
	base := filepath.Base(c)
	return base == "keytwig" || base == "keytwig.exe"
}

var loginWrappers = map[string]bool{
	"sudo": true, "command": true, "env": true, "exec": true, "nohup": true,
	"nice": true, "time": true, "eval": true, "builtin": true, "xargs": true,
	"timeout": true, "setsid": true, "stdbuf": true,
}

var shellKeywords = map[string]bool{
	"then": true, "else": true, "elif": true, "do": true, "!": true,
	"if": true, "while": true, "until": true,
}

func skipShellKeywords(fields []string, idx int) int {
	for idx < len(fields) && shellKeywords[cleanShellTok(fields[idx])] {
		idx++
	}
	return idx
}

func isEnvAssignTok(tok string) bool {
	c := cleanShellTok(tok)
	i := strings.IndexByte(c, '=')
	if i <= 0 {
		return false
	}
	for _, r := range c[:i] {
		if !(r == '_' || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

// splitShellSegments splits cmd on shell command separators. Both modes split
// on &&, ||, |, ;, newline, {, } and on a single unescaped & (excluding
// redirections 2>&1, &>, >& and <&), and on $(, backticks and subshell
// parentheses, so (cat .env) and echo $(cat .env) yield a cat segment.
// The login parameter is retained for call-site compatibility; both modes
// now split parentheses/substitutions. A | immediately after > (the >|
// noclobber redirection) is not a separator.
func splitShellSegments(cmd string, login bool) []string {
	var parts []string
	start := 0
	flush := func(end int) { parts = append(parts, cmd[start:end]) }
	i := 0
	for i < len(cmd) {
		c := cmd[i]
		if c == '\\' {
			i += 2
			if i > len(cmd) {
				i = len(cmd)
			}
			continue
		}
		if c == '$' && i+1 < len(cmd) && cmd[i+1] == '(' {
			flush(i)
			i += 2
			start = i
			continue
		}
		if c == '`' || c == '(' || c == ')' {
			flush(i)
			i++
			start = i
			continue
		}
		if c == '{' || c == '}' {
			flush(i)
			i++
			start = i
			continue
		}
		if c == '&' {
			if i+1 < len(cmd) && cmd[i+1] == '&' {
				flush(i)
				i += 2
				start = i
				continue
			}
			if i+1 < len(cmd) && cmd[i+1] == '>' {
				i++
				continue
			}
			if i > 0 && (cmd[i-1] == '>' || cmd[i-1] == '<') {
				i++
				continue
			}
			flush(i)
			i++
			start = i
			continue
		}
		if c == '|' {
			if i > 0 && cmd[i-1] == '>' {
				i++
				continue
			}
			if i+1 < len(cmd) && cmd[i+1] == '|' {
				flush(i)
				i += 2
			} else {
				flush(i)
				i++
			}
			start = i
			continue
		}
		if c == ';' || c == '\n' || c == '\r' {
			flush(i)
			i++
			start = i
			continue
		}
		i++
	}
	flush(len(cmd))
	return parts
}

// shellFields tokenizes s respecting single/double quotes and backslash
// escapes: quotes are removed and their contents joined into one token, so
// `lo"gin"` becomes login and `" keytwig ..."` becomes one script token.
func shellFields(s string) []string {
	var out []string
	var cur strings.Builder
	has := false
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == '\\':
			has = true
			if i+1 < len(s) {
				cur.WriteByte(s[i+1])
				i += 2
			} else {
				i++
			}
		case c == '\'':
			has = true
			i++
			for i < len(s) && s[i] != '\'' {
				cur.WriteByte(s[i])
				i++
			}
			if i < len(s) {
				i++
			}
		case c == '"':
			has = true
			i++
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' && i+1 < len(s) {
					cur.WriteByte(s[i+1])
					i += 2
					continue
				}
				cur.WriteByte(s[i])
				i++
			}
			if i < len(s) {
				i++
			}
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			if has {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
			i++
		default:
			has = true
			cur.WriteByte(c)
			i++
		}
	}
	if has {
		out = append(out, cur.String())
	}
	return out
}

// findSubcommand scans fields[start:] for the first of targets, skipping flag
// tokens (and the value of a flag without '='). Non-flag tokens before the
// target stop the scan. There is deliberately no cap on the number of flags
// skipped: arbitrarily many flags between `login` and its subcommand cannot
// bypass detection. Returns the index or -1.
func findSubcommand(fields []string, start int, targets ...string) int {
	for j := start; j < len(fields); j++ {
		t := cleanShellTok(fields[j])
		if t == "" {
			continue
		}
		isTarget := false
		for _, target := range targets {
			if t == target {
				isTarget = true
				break
			}
		}
		if isTarget {
			return j
		}
		if strings.HasPrefix(t, "-") {
			if strings.Contains(t, "=") {
				continue
			}
			if j+1 >= len(fields) {
				break
			}
			next := cleanShellTok(fields[j+1])
			nextIsTarget := false
			for _, target := range targets {
				if next == target {
					nextIsTarget = true
				}
			}
			if nextIsTarget || strings.HasPrefix(next, "-") {
				continue // boolean flag: the next token is not its value
			}
			j++ // also skip this flag's value
			continue
		}
		return -1
	}
	return -1
}

var blockedLoginSubcommands = []string{"resolve", "totp", "add", "update", "rm"}

// isBlockedLoginCommand reports whether fields[i] (a keytwig invocation)
// continues with `login` and a blocked subcommand, allowing flags and flag
// values in between (keytwig --agent bot login resolve ...).
func isBlockedLoginCommand(fields []string, i int) bool {
	loginIdx := findSubcommand(fields, i+1, "login")
	if loginIdx < 0 {
		return false
	}
	return findSubcommand(fields, loginIdx+1, blockedLoginSubcommands...) >= 0
}

// isLoginResolveOrTotp is kept under its historical name.
func isLoginResolveOrTotp(fields []string, i int) bool {
	return isBlockedLoginCommand(fields, i)
}

// wrapperHit records a leading wrapper token skipped by
// skipLeadingWrappersCollect (its index and basename).
type wrapperHit struct {
	idx  int
	base string
}

// redirectionAdvance reports whether fields[idx] is a leading redirection
// token (2>&1, </dev/null, 2>/dev/null, >file, 1>file, &>file, or a pure
// operator such as >, <, 2>, >>, >| followed by its target), and returns
// the index just past it (past the target too for pure operators).
func redirectionAdvance(fields []string, idx int) (int, bool) {
	if idx < 0 || idx >= len(fields) {
		return idx, false
	}
	t := strings.TrimSpace(fields[idx])
	if t == "" {
		return idx, false
	}
	i := 0
	if t[i] == '&' {
		i++
		if i >= len(t) || (t[i] != '>' && t[i] != '<') {
			return idx, false
		}
	} else {
		for i < len(t) && t[i] >= '0' && t[i] <= '9' {
			i++
		}
		if i >= len(t) || (t[i] != '>' && t[i] != '<') {
			return idx, false
		}
	}
	for i < len(t) && (t[i] == '<' || t[i] == '>' || t[i] == '&' || t[i] == '|') {
		i++
	}
	if i < len(t) {
		return idx + 1, true // attached target: 2>&1, >file, &>.env
	}
	if idx+1 < len(fields) {
		return idx + 2, true // pure operator: skip its target token too
	}
	return idx + 1, true
}

// skipLeadingWrappersCollect advances past leading shell keywords, env assignments,
// redirections and wrappers (sudo/env/timeout/setsid/stdbuf/...), skipping wrapper flags
// (and, for timeout, its positional duration argument). Wrappers are matched
// by basename so /usr/bin/env is recognised. It also returns the wrappers
// it skipped, so callers can inspect eval/env payloads.
func skipLeadingWrappersCollect(fields []string, idx int) (int, []wrapperHit) {
	var hits []wrapperHit
	for idx < len(fields) {
		idx = skipShellKeywords(fields, idx)
		if idx >= len(fields) {
			break
		}
		// Check redirections before cleanShellTok: a pure operator such as
		// > or < cleans to "" but must also skip its separate target token.
		if adv, ok := redirectionAdvance(fields, idx); ok {
			idx = adv
			continue
		}
		c := cleanShellTok(fields[idx])
		if c == "" {
			idx++
			continue
		}
		if isEnvAssignTok(c) {
			idx++
			continue
		}
		base := filepath.Base(c)
		if !loginWrappers[base] && !loginWrappers[c] {
			break
		}
		wrapper := base
		hits = append(hits, wrapperHit{idx: idx, base: wrapper})
		idx++
		for idx < len(fields) {
			fc := cleanShellTok(fields[idx])
			if fc == "" {
				idx++
				continue
			}
			if !strings.HasPrefix(fc, "-") || fc == "-" {
				break
			}
			if strings.Contains(fc, "=") {
				idx++
				continue
			}
			if idx+1 < len(fields) {
				nc := cleanShellTok(fields[idx+1])
				if isKeytwigTok(fields[idx+1]) || loginWrappers[filepath.Base(nc)] || loginWrappers[nc] || isEnvAssignTok(nc) || shellKeywords[nc] || strings.HasPrefix(nc, "-") {
					idx++
					continue
				}
				idx += 2
				continue
			}
			idx++
			break
		}
		if wrapper == "timeout" && idx < len(fields) {
			dc := cleanShellTok(fields[idx])
			if dc != "" && !isKeytwigTok(fields[idx]) && !loginWrappers[filepath.Base(dc)] && !loginWrappers[dc] && !isEnvAssignTok(dc) && !shellKeywords[dc] && !strings.HasPrefix(dc, "-") {
				idx++ // timeout duration positional
			}
		}
	}
	return idx, hits
}

// skipLeadingWrappers advances past leading shell keywords, env assignments,
// redirections and wrappers. See skipLeadingWrappersCollect.
func skipLeadingWrappers(fields []string, idx int) int {
	next, _ := skipLeadingWrappersCollect(fields, idx)
	return next
}

var shellNames = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true}

func isShellCFlag(tok string) bool {
	c := cleanShellTok(tok)
	return strings.HasPrefix(c, "-") && !strings.HasPrefix(c, "--") && len(c) > 1 && strings.Contains(c[1:], "c")
}

// extractShellCScripts returns the script argument of every `sh|bash|zsh|dash
// -c ...` invocation in fields, including combined short flags like -lc/-ec.
func extractShellCScripts(fields []string) []string {
	var scripts []string
	for i := 0; i < len(fields); i++ {
		if !shellNames[filepath.Base(cleanShellTok(fields[i]))] {
			continue
		}
		j := i + 1
		for j < len(fields) {
			fc := cleanShellTok(fields[j])
			if fc == "--" || fc == "-" || !strings.HasPrefix(fc, "-") {
				break
			}
			if strings.Contains(fc, "=") {
				j++
				continue
			}
			if isShellCFlag(fields[j]) {
				k := j + 1
				for k < len(fields) {
					kc := cleanShellTok(fields[k])
					// sh -c -- 'script' (and any non-script flag arguments
					// after -c): -- and flag-like tokens are not the script.
					if kc == "--" || (strings.HasPrefix(kc, "-") && kc != "-") {
						k++
						continue
					}
					break
				}
				if k < len(fields) {
					scripts = append(scripts, fields[k])
				}
				break
			}
			// A flag without `c` may consume the next token as its value
			// (e.g. bash -o pipefail -c ...); skip it when it is not a flag.
			j++
			if j < len(fields) {
				nc := cleanShellTok(fields[j])
				if nc != "" && !strings.HasPrefix(nc, "-") {
					j++
				}
			}
		}
	}
	return scripts
}

// hasShellCBefore reports whether a shell -c invocation precedes index end
// in fields (used for unquoted script continuations).
func hasShellCBefore(fields []string, end int) bool {
	for i := 0; i < end && i < len(fields); i++ {
		if !shellNames[filepath.Base(cleanShellTok(fields[i]))] {
			continue
		}
		for j := i + 1; j < end && j < len(fields); j++ {
			fc := cleanShellTok(fields[j])
			if fc == "--" {
				continue
			}
			if !strings.HasPrefix(fc, "-") {
				break
			}
			if isShellCFlag(fields[j]) {
				return true
			}
		}
	}
	return false
}

// extractEnvSPayload returns the payload of an `env -S <payload>`,
// `env --split-string=<payload>` or `env --split-string <payload>` form
// starting at fields[envIdx] (env or /usr/bin/env).
func extractEnvSPayload(fields []string, envIdx int) (string, bool) {
	for j := envIdx + 1; j < len(fields); j++ {
		t := cleanShellTok(fields[j])
		if t == "" {
			continue
		}
		if t == "--" {
			return "", false
		}
		if strings.HasPrefix(t, "--split-string=") {
			payload := strings.TrimPrefix(t, "--split-string=")
			if payload != "" {
				return payload, true
			}
			if j+1 < len(fields) {
				return fields[j+1], true
			}
			return "", false
		}
		if t == "--split-string" || t == "-S" {
			if j+1 < len(fields) {
				return fields[j+1], true
			}
			return "", false
		}
		if strings.HasPrefix(t, "-S") && len(t) > 2 {
			return t[2:], true
		}
		if t == "-u" || t == "--unset" {
			j++
			continue
		}
		if strings.HasPrefix(t, "--unset=") {
			continue
		}
		if strings.HasPrefix(t, "-u") && !strings.HasPrefix(t, "--") {
			continue
		}
		if strings.HasPrefix(t, "-") && t != "-" {
			if strings.Contains(t, "=") {
				continue
			}
			if !strings.HasPrefix(t, "--") {
				if idx := strings.IndexByte(t, 'S'); idx >= 0 {
					if idx == len(t)-1 {
						if j+1 < len(fields) {
							return fields[j+1], true
						}
						return "", false
					}
					return t[idx+1:], true
				}
			}
			continue
		}
		return "", false
	}
	return "", false
}

// extractEvalEnvPayloads returns payloads hidden behind leading eval or
// env -S/--split-string wrappers: for eval the remaining (already unquoted)
// arguments joined with spaces, for env the -S payload. Callers re-check
// each payload recursively.
func extractEvalEnvPayloads(fields []string) []string {
	_, hits := skipLeadingWrappersCollect(fields, 0)
	var out []string
	for _, h := range hits {
		switch h.base {
		case "eval":
			if h.idx+1 < len(fields) {
				payload := strings.TrimSpace(strings.Join(fields[h.idx+1:], " "))
				if payload != "" {
					out = append(out, payload)
				}
			}
		case "env":
			if payload, ok := extractEnvSPayload(fields, h.idx); ok && strings.TrimSpace(payload) != "" {
				out = append(out, payload)
			}
		}
	}
	return out
}

func isBoolRunFlag(t string) bool {
	switch t {
	case "-p", "--project", "--all", "--no-redact", "-h", "--help":
		return true
	}
	if strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && len(t) > 1 {
		for _, r := range t[1:] {
			if r != 'p' && r != 'h' {
				return false
			}
		}
		return true
	}
	return false
}

// keytwigRunInfo reports whether fields are a `keytwig run ...` invocation
// and returns the wrapped command (after `--`, or the first positional
// command argument, skipping run flags and their values), plus whether
// --no-redact appears among the run flags before the wrapped command.
func keytwigRunInfo(fields []string) (string, bool, bool) {
	eff := skipLeadingWrappers(fields, 0)
	if eff >= len(fields) || !isKeytwigTok(fields[eff]) {
		return "", false, false
	}
	runIdx := findSubcommand(fields, eff+1, "run")
	if runIdx < 0 {
		return "", false, false
	}
	innerIdx := len(fields)
	for j := runIdx + 1; j < len(fields); {
		t := cleanShellTok(fields[j])
		if t == "" {
			j++
			continue
		}
		if t == "--" {
			innerIdx = j + 1
			break
		}
		if strings.HasPrefix(t, "-") && t != "-" {
			if strings.Contains(t, "=") || isBoolRunFlag(t) {
				j++
				continue
			}
			if strings.HasPrefix(t, "--") {
				j += 2
				continue
			}
			if len(t) > 2 && !strings.HasSuffix(t, "k") {
				j++
				continue
			}
			j += 2
			continue
		}
		innerIdx = j
		break
	}
	hasNoRedact := false
	for k := runIdx + 1; k < innerIdx && k < len(fields); k++ {
		t := cleanShellTok(fields[k])
		if t == "--no-redact" || strings.HasPrefix(t, "--no-redact=") {
			hasNoRedact = true
			break
		}
	}
	inner := ""
	if innerIdx < len(fields) {
		inner = strings.Join(fields[innerIdx:], " ")
	}
	return inner, true, hasNoRedact
}

// blockedLoginCommand detects attempts to run blocked `keytwig login ...`
// subcommands (resolve/totp/add/update/rm) from a shell. Covers paths,
// intra-word quotes/backslashes, leading env assignments and wrappers
// (sudo/env/timeout/setsid/stdbuf/... by basename), shell keywords,
// pipelines, single-& and brace separators, command substitutions
// $(...)/backticks, subshells, and sh/bash/zsh/dash -c forms (the -c script
// is extracted and re-checked recursively, depth-capped).
func blockedLoginCommand(cmd string) bool {
	return blockedLoginCommandDepth(cmd, 0)
}

func blockedLoginCommandDepth(cmd string, depth int) bool {
	if depth > 4 {
		return false
	}
	for _, seg := range splitShellSegments(cmd, true) {
		fields := shellFields(seg)
		if len(fields) == 0 {
			continue
		}
		if depth < 4 {
			for _, script := range extractShellCScripts(fields) {
				if blockedLoginCommandDepth(script, depth+1) {
					return true
				}
			}
			for _, payload := range extractEvalEnvPayloads(fields) {
				if blockedLoginCommandDepth(payload, depth+1) {
					return true
				}
			}
			if inner, isRun, _ := keytwigRunInfo(fields); isRun && inner != "" {
				if blockedLoginCommandDepth(inner, depth+1) {
					return true
				}
			}
		}
		idx := skipLeadingWrappers(fields, 0)
		if idx < len(fields) && isKeytwigTok(fields[idx]) && isBlockedLoginCommand(fields, idx) {
			return true
		}
		for i, tok := range fields {
			if i == 0 || !isKeytwigTok(tok) {
				continue
			}
			if hasShellCBefore(fields, i) && isBlockedLoginCommand(fields, i) {
				return true
			}
		}
	}
	return false
}

func samePath(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	return ca == cb || strings.EqualFold(ca, cb) && filepath.Separator == '\\'
}

var configMutatorCommands = map[string]bool{
	"cp": true, "mv": true, "install": true, "tee": true, "dd": true,
	"truncate": true, "shred": true, "rm": true, "rsync": true, "ln": true, "patch": true,
}

// isConfigMutationSegment reports whether the effective command of a segment
// mutates its file operands (cp/mv/tee/dd/... or sed/perl with -i).
func isConfigMutationSegment(fields []string, effIdx int) bool {
	if effIdx < 0 || effIdx >= len(fields) {
		return false
	}
	cmdBase := filepath.Base(cleanShellTok(fields[effIdx]))
	if cmdBase == "sed" || cmdBase == "perl" {
		for _, t := range fields[effIdx+1:] {
			ct := cleanShellTok(t)
			if ct == "-i" || strings.HasPrefix(ct, "-i") || ct == "--in-place" || strings.HasPrefix(ct, "--in-place=") {
				return true
			}
		}
		return false
	}
	return configMutatorCommands[cmdBase]
}

// isRedirectionOperatorToken reports whether t is a pure redirection
// operator token such as >, >>, >|, 2>, 2>&, <& or &> (no attached target).
func isRedirectionOperatorToken(t string) bool {
	t = strings.TrimSpace(t)
	if t == "" {
		return false
	}
	i := 0
	if t[i] == '&' {
		i++
		if i >= len(t) || (t[i] != '>' && t[i] != '<') {
			return false
		}
	} else {
		for i < len(t) && t[i] >= '0' && t[i] <= '9' {
			i++
		}
		if i >= len(t) || (t[i] != '>' && t[i] != '<') {
			return false
		}
	}
	for i < len(t) && (t[i] == '<' || t[i] == '>' || t[i] == '&' || t[i] == '|') {
		i++
	}
	return i == len(t)
}

func stripRedirectionPrefix(c string) string {
	i := 0
	if i < len(c) && c[i] == '&' {
		i++ // &> / &>> prefix (and & before >)
	}
	for i < len(c) && ((c[i] >= '0' && c[i] <= '9') || c[i] == '<' || c[i] == '>' || c[i] == '&' || c[i] == '|') {
		i++
	}
	// Only strip when a redirection operator was actually present.
	if !strings.ContainsRune(c[:i], '>') && !strings.ContainsRune(c[:i], '<') {
		return c
	}
	return c[i:]
}

func isRedirectionTarget(fields []string, tokIdx int, rawTok string) bool {
	for i := 0; i < len(rawTok); i++ {
		if rawTok[i] == '>' {
			if i+1 < len(rawTok) && rawTok[i+1] == '&' {
				return false // >&2 style, not a file target
			}
			return true
		}
		if rawTok[i] == '<' {
			return false
		}
	}
	if tokIdx > 0 {
		prev := strings.TrimSpace(fields[tokIdx-1])
		if prev == ">" || prev == ">>" || strings.HasSuffix(prev, ">") || isRedirectionOperatorToken(prev) {
			return true
		}
	}
	return false
}

func checkShellCommand(cmd, cwd string, p vault.Paths) string {
	return checkShellCommandDepth(cmd, cwd, p, 0)
}

func checkShellCommandDepth(cmd, cwd string, p vault.Paths, depth int) string {
	if blockedLoginCommandDepth(cmd, depth) {
		return "keytwig login resolve/totp/add/update/rm (zero-leak browser bridge / mutating login commands)"
	}
	for _, seg := range splitShellSegments(cmd, false) {
		fields := shellFields(seg)
		if len(fields) == 0 {
			continue
		}
		if depth < 4 {
			for _, script := range extractShellCScripts(fields) {
				if reason := checkShellCommandDepth(script, cwd, p, depth+1); reason != "" {
					return reason
				}
			}
			for _, payload := range extractEvalEnvPayloads(fields) {
				if reason := checkShellCommandDepth(payload, cwd, p, depth+1); reason != "" {
					return reason
				}
			}
		}
		effIdx := skipLeadingWrappers(fields, 0)
		firstBase := ""
		if effIdx < len(fields) {
			firstBase = filepath.Base(cleanShellTok(fields[effIdx]))
		}
		if inner, isRun, hasNoRedact := keytwigRunInfo(fields); isRun {
			if inner != "" && depth < 4 {
				if reason := checkShellCommandDepth(inner, cwd, p, depth+1); reason != "" {
					return reason
				}
			}
			if hasNoRedact {
				return "keytwig run --no-redact (unmasked secret output)"
			}
			continue
		}
		if firstBase == "keytwig" || firstBase == "keytwig.exe" {
			if !strings.Contains(seg, "$(") && !strings.Contains(seg, "`") {
				continue
			}
		}
		effSeg := strings.Join(fields[effIdx:], " ")
		if envDumpRe.MatchString(effSeg) || envDumpRe.MatchString(strings.TrimSpace(seg)) {
			return "raw environment dump"
		}
		mutation := isConfigMutationSegment(fields, effIdx)
		for tokIdx, tok := range fields {
			if tok == "" {
				continue
			}
			candidates := []string{tok}
			if idx := strings.IndexByte(tok, '='); idx > 0 {
				candidates = append(candidates, tok[idx+1:])
			}
			for _, c := range candidates {
				c = stripRedirectionPrefix(c)
				c = strings.TrimLeft(c, "<>")
				c = strings.Trim(c, "\"'")
				for {
					prev := c
					c = strings.TrimSpace(c)
					c = strings.TrimPrefix(c, "$(")
					c = strings.TrimLeft(c, "(`")
					c = strings.TrimRight(c, ")`\"'")
					c = strings.Trim(c, "\"'")
					if c == prev {
						break
					}
				}
				if c == "" || strings.HasPrefix(c, "-") {
					continue
				}
				{
					cleaned := expandPath(c, cwd)
					if isKeytwigConfigPath(cleaned, p) {
						if mutation || isRedirectionTarget(fields, tokIdx, tok) {
							return "keytwig config file (config.toml)"
						}
						continue // read-only reference to config.toml is allowed
					}
				}
				if reason := checkPath(c, cwd, p); reason != "" {
					return reason
				}
			}
		}
	}
	return ""
}
