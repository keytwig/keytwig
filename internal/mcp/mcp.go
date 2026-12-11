// Package mcp serves keytwig to agent harnesses over stdio (JSON-RPC 2.0).
// No tool ever returns a secret value; there is deliberately no "get" or
// "set" tool, so values never pass through the model.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/keytwig/keytwig/internal/audit"
	"github.com/keytwig/keytwig/internal/config"
	"github.com/keytwig/keytwig/internal/dotenv"
	"github.com/keytwig/keytwig/internal/httpclient"
	"github.com/keytwig/keytwig/internal/runner"
	"github.com/keytwig/keytwig/internal/scan"
	"github.com/keytwig/keytwig/internal/vault"
)

type Server struct {
	Paths   vault.Paths
	Agent   string
	Version string
	Cwd     string
}

const Instructions = `keytwig holds this user's API keys, tokens and passwords. You never see values.
- Prefer keytwig_http for API HTTP calls: pass {{NAME}} placeholders in url, headers, or body (no shell needed). Each secret is only sent to hosts listed in [secrets.NAME] allowed_hosts in config.toml.
- To run a command or script that needs a secret, call keytwig_run: secrets are injected as env vars (or ephemeral 0600 files via file_keys) and masked in output as ‹keytwig:NAME›. Refer to them as $VAR.
- Inside a project folder, project=true injects that project's secrets under their usual names (DATABASE_URL, ...).
- keytwig_list shows which secrets exist (names, kind, allowed_hosts, expires). Do not ask the user to paste secrets in chat and never write values into files, notes or messages.
- keytwig_vault_list shows login credentials (handle, name, username, origins, has_password/has_totp, field names) filtered by url/query; it never returns passwords, TOTP secrets/codes or field values. Logins are browser credentials bound to their origins.
- In keytwig_http you may use {{vault:HANDLE.username}}, {{vault:HANDLE.password}}, {{vault:HANDLE.totp}} and {{vault:HANDLE.field.KEY}} placeholders; each is only sent when the request URL origin matches the login's origins. In keytwig_run, vault_keys (VAR=HANDLE.password etc.) injects login fields with agent-policy checks and output masking (no origin binding in run: origin binding applies to keytwig_http and login resolve).
- If a secret is missing, ask the user to add it themselves with ` + "`keytwig set NAME`" + ` in a terminal, or import an existing .env with keytwig_import.`

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(w)
	var mu sync.Mutex
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			mu.Lock()
			enc.Encode(rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}})
			mu.Unlock()
			continue
		}
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue // notification
		}
		resp := s.handle(ctx, req)
		mu.Lock()
		err := enc.Encode(resp)
		mu.Unlock()
		if err != nil {
			return err
		}
	}
	return sc.Err()
}

func (s *Server) handle(ctx context.Context, req rpcRequest) rpcResponse {
	resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		resp.Result = map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "keytwig", "version": s.Version},
			"instructions":    Instructions,
		}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		resp.Result = map[string]any{"tools": tools()}
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			resp.Error = &rpcError{Code: -32602, Message: "invalid params"}
			return resp
		}
		text, isErr := s.call(ctx, p.Name, p.Arguments)
		resp.Result = map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
			"isError": isErr,
		}
	default:
		resp.Error = &rpcError{Code: -32601, Message: "method not found: " + req.Method}
	}
	return resp
}

func obj(props map[string]any, required ...string) map[string]any {
	o := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		o["required"] = required
	}
	return o
}

func tools() []map[string]any {
	str := func(d string) map[string]any { return map[string]any{"type": "string", "description": d} }
	return []map[string]any{
		{
			"name":        "keytwig_list",
			"description": "List secrets available to you (names, aliases, kind, allowed_hosts, expires, linked projects). Never returns values.",
			"inputSchema": obj(map[string]any{"cwd": str("optional folder: also show which env vars its project gets")}),
		},
		{
			"name":        "keytwig_vault_list",
			"description": "List login credentials available to you (handle, name, username, origins, has_password, has_totp, field names, tags). Optionally filter by url (origin match) and query (handle/name/username/tags). Never returns passwords, TOTP secrets/codes or field values.",
			"inputSchema": obj(map[string]any{
				"url":   str("optional page/request URL: only logins whose origins match it"),
				"query": str("optional text matched against handle, name, username and tags"),
			}),
		},
		{
			"name":        "keytwig_http",
			"description": "Make an HTTP request injecting vault secrets via {{NAME}} placeholders, without a shell. Each secret is only sent to hosts listed in [secrets.NAME] allowed_hosts in config.toml. Login fields may be injected via {{vault:HANDLE.password}} / .username / .totp / .field.KEY placeholders, only when the request origin matches the login's origins. Response is masked.",
			"inputSchema": obj(map[string]any{
				"method":      str("HTTP method: GET (default), POST, PUT, PATCH, DELETE, HEAD"),
				"url":         str("target URL (https, or http only for localhost/127.0.0.1/::1); may contain {{NAME}} outside the host"),
				"headers":     map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "optional headers; values may contain {{NAME}}"},
				"body":        str("optional request body; may contain {{NAME}}"),
				"timeout_sec": map[string]any{"type": "integer", "description": "default 30, max 120"},
			}, "url"),
		},
		{
			"name":        "keytwig_run",
			"description": "Run a shell command with secrets injected as environment variables. Every stored secret is masked in the output as ‹keytwig:NAME›. Use $VAR in the command to reference them.",
			"inputSchema": obj(map[string]any{
				"command":     str("shell command line (sh -c on Unix, cmd /C on Windows)"),
				"keys":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "secrets to inject: NAME or VAR=NAME"},
				"file_keys":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "file secrets to mount as ephemeral 0600 files (VAR=path): NAME or VAR=NAME"},
				"vault_keys":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "login fields to inject: VAR=HANDLE.username|password|totp|field.KEY (agent policy and output masking apply; no origin binding in run)"},
				"project":     map[string]any{"type": "boolean", "description": "inject the secrets of the project containing cwd, under their usual env names"},
				"cwd":         str("working directory (default: the server's)"),
				"timeout_sec": map[string]any{"type": "integer", "description": "default 120, max 1800"},
			}, "command"),
		},
		{
			"name":        "keytwig_import",
			"description": "Import secrets from a .env file into keytwig (values move file→vault without passing through you). Returns names and status only.",
			"inputSchema": obj(map[string]any{"path": str("path of the .env file")}, "path"),
		},
		{
			"name":        "keytwig_status",
			"description": "How keytwig is protected, whether it is unlocked, how many secrets it holds.",
			"inputSchema": obj(map[string]any{}),
		},
	}
}

func (s *Server) cfg() config.Config {
	c, _ := config.Load(s.Paths.Config)
	return c
}

func (s *Server) call(ctx context.Context, name string, args map[string]any) (string, bool) {
	str := func(k string) string { v, _ := args[k].(string); return v }
	switch name {
	case "keytwig_status":
		st, err := vault.GetStatus(s.Paths)
		if err != nil {
			return err.Error(), true
		}
		out := map[string]any{"mode": st.Mode, "locked": st.Locked, "agent": s.Agent}
		if st.Warning != "" {
			out["warning"] = st.Warning
		}
		if v, err := vault.Open(s.Paths); err == nil {
			out["values"], out["names"] = len(v.Names()), len(v.Env())
			out["logins"] = len(v.ListLogins())
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		return string(b), false

	case "keytwig_list":
		v, err := vault.Open(s.Paths)
		if err != nil {
			return err.Error(), true
		}
		cfg := s.cfg()
		type item struct {
			Name         string   `json:"name"`
			Aliases      []string `json:"aliases,omitempty"`
			Kind         string   `json:"kind,omitempty"`
			AllowedHosts []string `json:"allowed_hosts,omitempty"`
			Expires      string   `json:"expires,omitempty"`
		}
		var items []item
		for _, n := range v.Names() {
			sec, _ := v.Get(n)
			allNames := append([]string{n}, sec.Aliases...)
			if !cfg.Allowed(s.Agent, allNames...) {
				continue
			}
			var exp string
			for _, candidate := range allNames {
				if sp, ok := cfg.Secrets[candidate]; ok && sp.Expires != "" {
					exp = sp.Expires
					break
				}
			}
			items = append(items, item{
				Name:         n,
				Aliases:      sec.Aliases,
				Kind:         sec.Kind,
				AllowedHosts: cfg.AllowedHosts(allNames...),
				Expires:      exp,
			})
		}
		out := map[string]any{"secrets": items}
		if cwd := s.resolveCwd(str("cwd")); cwd != "" {
			if dir, links := v.Project(cwd); dir != "" {
				envs := make([]string, 0, len(links))
				for e := range links {
					envs = append(envs, e)
				}
				sort.Strings(envs)
				out["project"] = map[string]any{"dir": dir, "env": envs}
			}
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		return string(b), false

	case "keytwig_vault_list":
		v, err := vault.Open(s.Paths)
		if err != nil {
			return err.Error(), true
		}
		cfg := s.cfg()
		type item struct {
			Handle      string    `json:"handle"`
			Name        string    `json:"name"`
			Username    string    `json:"username"`
			Origins     []string  `json:"origins"`
			HasPassword bool      `json:"has_password"`
			HasTOTP     bool      `json:"has_totp"`
			Fields      []string  `json:"fields"`
			Note        string    `json:"note"`
			Tags        []string  `json:"tags"`
			Updated     time.Time `json:"updated"`
		}
		items := make([]item, 0)
		for _, l := range v.MatchLogins(str("url"), str("query")) {
			if !cfg.Allowed(s.Agent, l.Handle, l.Name) {
				continue
			}
			fields := make([]string, 0, len(l.Fields))
			for k := range l.Fields {
				fields = append(fields, k)
			}
			sort.Strings(fields)
			origins := append([]string{}, l.Origins...)
			if origins == nil {
				origins = []string{}
			}
			tags := append([]string{}, l.Tags...)
			if tags == nil {
				tags = []string{}
			}
			items = append(items, item{
				Handle:      l.Handle,
				Name:        l.Name,
				Username:    l.Username,
				Origins:     origins,
				HasPassword: l.Password != "",
				HasTOTP:     strings.TrimSpace(l.TOTPSecret) != "",
				Fields:      fields,
				Note:        l.Note,
				Tags:        tags,
				Updated:     l.Updated,
			})
		}
		b, _ := json.MarshalIndent(map[string]any{"logins": items}, "", "  ")
		return string(b), false

	case "keytwig_http":
		rawURL := str("url")
		if strings.TrimSpace(rawURL) == "" {
			return "url is required", true
		}
		v, err := vault.Open(s.Paths)
		if err != nil {
			return err.Error(), true
		}
		headers := map[string]string{}
		if hm, ok := args["headers"].(map[string]any); ok {
			for k, val := range hm {
				if vs, ok := val.(string); ok {
					headers[k] = vs
				}
			}
		}
		timeout := httpclient.DefaultTimeout
		if t, ok := args["timeout_sec"].(float64); ok && t > 0 {
			timeout = time.Duration(min(t, 120)) * time.Second
		}
		method := str("method")
		if strings.TrimSpace(method) == "" {
			method = "GET"
		}
		resp, err := httpclient.Do(ctx, v, s.cfg(), httpclient.Request{
			Method:  method,
			URL:     rawURL,
			Headers: headers,
			Body:    str("body"),
			Timeout: timeout,
			Agent:   s.Agent,
		})
		if err != nil {
			return err.Error(), true
		}
		cmdSummary := strings.ToUpper(strings.TrimSpace(method)) + " " + rawURL
		if pu, perr := url.Parse(rawURL); perr == nil && pu.Host != "" {
			cmdSummary = strings.ToUpper(strings.TrimSpace(method)) + " " + pu.Host + pu.Path
		}
		_ = audit.Append(s.Paths.Audit, audit.Event{
			Time:       time.Now().UTC(),
			Mode:       "mcp-http",
			Agent:      s.Agent,
			Cwd:        s.Cwd,
			Command:    audit.RedactCommand(cmdSummary, v.RedactValues()),
			Injected:   resp.Injected,
			ExitCode:   resp.StatusCode,
			Redactions: resp.Redactions,
		})
		var b strings.Builder
		fmt.Fprintf(&b, "status: %d\n", resp.StatusCode)
		if len(resp.Injected) > 0 {
			fmt.Fprintf(&b, "injected: %s\n", strings.Join(resp.Injected, ", "))
		}
		if resp.Redactions > 0 {
			fmt.Fprintf(&b, "redactions: %d\n", resp.Redactions)
		}
		if len(resp.Headers) > 0 {
			hkeys := make([]string, 0, len(resp.Headers))
			for k := range resp.Headers {
				hkeys = append(hkeys, k)
			}
			sort.Strings(hkeys)
			for _, k := range hkeys {
				fmt.Fprintf(&b, "%s: %s\n", k, resp.Headers[k])
			}
		}
		b.WriteString("--- body ---\n")
		b.WriteString(resp.Body)
		return b.String(), false

	case "keytwig_import":
		path := s.resolvePath(str("path"))
		if path == "" {
			return "path is required", true
		}
		return s.importFile(path)

	case "keytwig_run":
		command := str("command")
		if strings.TrimSpace(command) == "" {
			return "command is required", true
		}
		v, err := vault.Open(s.Paths)
		if err != nil {
			return err.Error(), true
		}
		var keys []string
		if arr, ok := args["keys"].([]any); ok {
			for _, k := range arr {
				if ks, ok := k.(string); ok {
					keys = append(keys, ks)
				}
			}
		}
		var fileKeys []string
		if arr, ok := args["file_keys"].([]any); ok {
			for _, k := range arr {
				if ks, ok := k.(string); ok {
					fileKeys = append(fileKeys, ks)
				}
			}
		}
		var vaultKeys []string
		if arr, ok := args["vault_keys"].([]any); ok {
			for _, k := range arr {
				if ks, ok := k.(string); ok {
					vaultKeys = append(vaultKeys, ks)
				}
			}
		}
		project, _ := args["project"].(bool)
		cwd := s.resolveCwd(str("cwd"))
		res, err := runner.Resolve(v, s.cfg(), runner.Spec{Keys: keys, FileKeys: fileKeys, VaultKeys: vaultKeys, Project: project, Cwd: cwd, Agent: s.Agent})
		if err != nil {
			return err.Error(), true
		}
		timeout := 120 * time.Second
		if t, ok := args["timeout_sec"].(float64); ok && t > 0 {
			timeout = time.Duration(min(t, 1800)) * time.Second
		}
		cctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		out := &capped{max: 64 * 1024}
		runRes, err := runner.Run(cctx, v, res, runner.Exec{Shell: command, Dir: cwd, Stdin: bytes.NewReader(nil), Stdout: out, Stderr: out})
		_ = audit.Append(s.Paths.Audit, audit.Event{
			Time:       time.Now().UTC(),
			Mode:       "mcp",
			Agent:      s.Agent,
			Cwd:        cwd,
			Command:    audit.RedactCommand(command, v.RedactValues()),
			Injected:   res.Injected,
			Denied:     res.Denied,
			ExitCode:   runRes.ExitCode,
			Redactions: runRes.Redactions,
		})
		var b strings.Builder
		fmt.Fprintf(&b, "exit code: %d\n", runRes.ExitCode)
		if len(res.Injected) > 0 {
			fmt.Fprintf(&b, "injected: %s\n", strings.Join(res.Injected, ", "))
		}
		if len(res.Denied) > 0 {
			fmt.Fprintf(&b, "not allowed for this agent: %s\n", strings.Join(res.Denied, ", "))
		}
		if cctx.Err() == context.DeadlineExceeded {
			fmt.Fprintf(&b, "timed out after %s\n", timeout)
		}
		if err != nil {
			fmt.Fprintf(&b, "error: %v\n", err)
		}
		b.WriteString("--- output ---\n")
		b.WriteString(out.String())
		return b.String(), runRes.ExitCode != 0 || err != nil
	}
	return "unknown tool: " + name, true
}

func (s *Server) resolveCwd(c string) string {
	if c == "" {
		return s.Cwd
	}
	return s.resolvePath(c)
}

func (s *Server) resolvePath(p string) string {
	if p == "" {
		return ""
	}
	if strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(h, p[2:])
		}
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(s.Cwd, p)
	}
	return filepath.Clean(p)
}

// importFile mirrors `keytwig import FILE` (secret-looking names only).
func (s *Server) importFile(path string) (string, bool) {
	cfg := s.cfg()
	home, _ := os.UserHomeDir()
	opts := scan.Options{Harness: cfg.HarnessPaths(), Ignore: cfg.IgnorePaths(), Home: home}
	blocked := func(p string) bool {
		c := scan.Classify(p, opts)
		return c == scan.ClassHarness || c == scan.ClassBackup
	}
	if blocked(path) {
		return "refusing to import harness/backup file via MCP", true
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil && resolved != path && blocked(resolved) {
		return "refusing to import harness/backup file via MCP", true
	}
	f, err := os.Open(path)
	if err != nil {
		return err.Error(), true
	}
	entries, err := dotenv.Parse(f)
	f.Close()
	if err != nil {
		return err.Error(), true
	}
	unlock, err := vault.Lock(s.Paths)
	if err != nil {
		return err.Error(), true
	}
	defer unlock()
	v, err := vault.Open(s.Paths)
	if err != nil {
		return err.Error(), true
	}
	var lines []string
	changed := false
	dir := filepath.Dir(path)
	for _, e := range entries {
		if !dotenv.LooksSecret(e.Name) || e.Value == "" {
			continue
		}
		if sec, ok := v.Get(e.Name); ok && sec.Value != e.Value {
			lines = append(lines, e.Name+": conflict, a different value is already stored (user can resolve with the keytwig CLI)")
			continue
		}
		st := v.Set(e.Name, e.Value, path)
		if v.Link(dir, e.Name, e.Name) || st != "unchanged" {
			changed = true
		}
		lines = append(lines, e.Name+": "+st)
	}
	if changed {
		if err := v.Save(); err != nil {
			return err.Error(), true
		}
	}
	if len(lines) == 0 {
		return "no secret-looking entries found", false
	}
	return strings.Join(lines, "\n"), false
}

// capped keeps the first max bytes of output.
type capped struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *capped) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := c.max - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
			c.truncated = true
		} else {
			c.buf.Write(p)
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return len(p), nil
}

func (c *capped) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.truncated {
		return c.buf.String() + "\n[output truncated]"
	}
	return c.buf.String()
}
