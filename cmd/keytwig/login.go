package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/keytwig/keytwig/internal/audit"
	"github.com/keytwig/keytwig/internal/config"
	"github.com/keytwig/keytwig/internal/vault"
)

// loginPayload is the --json-stdin shape for login add/update. Pointer fields
// distinguish "absent" from "empty" on update. Secrets travel on stdin, never
// in argv, so GUI callers (e.g. vise) can drive this safely.
type loginPayload struct {
	Name       *string            `json:"name"`
	Handle     *string            `json:"handle"`
	Username   *string            `json:"username"`
	Password   *string            `json:"password"`
	Origins    *[]string          `json:"origins"`
	TOTPSecret *string            `json:"totpSecret"`
	TOTPAlias  *string            `json:"totp"`
	Fields     *map[string]string `json:"fields"`
	Note       *string            `json:"note"`
	Tags       *[]string          `json:"tags"`
}

func (p *loginPayload) totp() *string {
	if p == nil {
		return nil
	}
	if p.TOTPSecret != nil {
		return p.TOTPSecret
	}
	return p.TOTPAlias
}

func readLoginPayload() (*loginPayload, error) {
	const maxPayload = 1 << 20
	b, err := io.ReadAll(io.LimitReader(os.Stdin, maxPayload+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxPayload {
		return nil, fmt.Errorf("login payload exceeds 1 MiB limit")
	}
	var p loginPayload
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("invalid --json-stdin payload: %w", err)
	}
	return &p, nil
}

// loginMeta is the safe listing shape: metadata and field key names only,
// never secret values.
type loginMeta struct {
	Handle      string    `json:"handle"`
	Name        string    `json:"name"`
	Username    string    `json:"username"`
	Origins     []string  `json:"origins"`
	HasPassword bool      `json:"has_password"`
	HasTOTP     bool      `json:"has_totp"`
	Fields      []string  `json:"fields"`
	Note        string    `json:"note,omitempty"`
	Tags        []string  `json:"tags"`
	Updated     time.Time `json:"updated"`
}

func metaOfLogin(l *vault.Login) loginMeta {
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
	return loginMeta{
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
	}
}

func printLoginJSON(l *vault.Login) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(metaOfLogin(l))
}

// readSecretLine reads one secret: masked prompt on a terminal, otherwise one
// line from the (shared) piped-stdin reader.
func readSecretLine(r *bufio.Reader, prompt string) (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	line, err := r.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func validFieldKey(k string) bool {
	if k == "" || len(k) > 64 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		alnum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !alnum {
				return false
			}
			continue
		}
		if !alnum && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func normalizeOriginsList(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, o := range in {
		n, err := vault.NormalizeOrigin(o)
		if err != nil {
			return nil, err
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out, nil
}

// parseFieldFlags handles repeatable --field entries: KEY (value prompted on a
// terminal or read as the next stdin line) or KEY=VALUE. The key is validated
// before it is ever formatted into an error or a prompt, and errors never
// echo the raw entry: `--field =secret` or `--field PIN:secret` must not
// leak the secret part into stderr.
func parseFieldFlags(entries []string, r *bufio.Reader, jsonStdin bool) (map[string]string, error) {
	out := map[string]string{}
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		key, value, hasValue := e, "", false
		if i := strings.IndexByte(e, '='); i >= 0 {
			key, value, hasValue = strings.TrimSpace(e[:i]), e[i+1:], true
		}
		if !validFieldKey(key) {
			return nil, fmt.Errorf("invalid --field: invalid field key (expected KEY or KEY=VALUE)")
		}
		if !hasValue {
			if jsonStdin {
				return nil, fmt.Errorf("--field %s needs a value from the terminal/stdin, which conflicts with --json-stdin; use KEY=VALUE or the payload fields", key)
			}
			v, err := readSecretLine(r, key+": ")
			if err != nil {
				return nil, err
			}
			value = v
		}
		out[key] = value
	}
	return out, nil
}

func loginCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "login",
		Short: "Site credentials bound to origins (username/password/TOTP), bridging to the browser",
	}
	c.AddCommand(loginAddCmd(), loginLsCmd(), loginUpdateCmd(), loginRmCmd(), loginTotpCmd(), loginResolveCmd())
	return c
}

func loginAddCmd() *cobra.Command {
	var handle, username, note, totpVal string
	var origins, tags, fieldFlags []string
	var passwordStdin, totpStdin, jsonStdin, asJSON bool
	c := &cobra.Command{
		Use:   "add [name]",
		Short: "Add a login credential (password/TOTP/fields via prompt, stdin or --json-stdin, never listed back)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if jsonStdin && (passwordStdin || totpStdin) {
				return fmt.Errorf("--json-stdin cannot be combined with --password-stdin/--totp-stdin")
			}
			reader := bufio.NewReader(os.Stdin)
			var payload *loginPayload
			if jsonStdin {
				p, err := readLoginPayload()
				if err != nil {
					return err
				}
				payload = p
			}
			login := &vault.Login{}
			if payload != nil {
				if payload.Name != nil {
					login.Name = *payload.Name
				}
				if payload.Handle != nil {
					login.Handle = *payload.Handle
				}
				if payload.Username != nil {
					login.Username = *payload.Username
				}
				if payload.Origins != nil {
					login.Origins = append([]string{}, (*payload.Origins)...)
				}
				if payload.Fields != nil {
					login.Fields = make(map[string]string, len(*payload.Fields))
					for k, v := range *payload.Fields {
						login.Fields[k] = v
					}
				}
				if payload.Note != nil {
					login.Note = *payload.Note
				}
				if payload.Tags != nil {
					login.Tags = append([]string{}, (*payload.Tags)...)
				}
				if pw := payload.Password; pw != nil {
					login.Password = *pw
				}
				if tp := payload.totp(); tp != nil {
					login.TOTPSecret = *tp
				}
			}
			if len(args) == 1 && strings.TrimSpace(args[0]) != "" {
				login.Name = args[0]
			}
			if handle != "" {
				login.Handle = handle
			}
			if username != "" {
				login.Username = username
			}
			if len(origins) > 0 {
				login.Origins = append([]string{}, origins...)
			}
			if note != "" {
				login.Note = note
			}
			if len(tags) > 0 {
				login.Tags = append([]string{}, tags...)
			}
			if strings.TrimSpace(login.Name) == "" {
				return fmt.Errorf("login name is required (argument or --json-stdin name)")
			}

			// Secret acquisition order on stdin: password, then TOTP, then fields.
			if payload == nil || payload.Password == nil {
				switch {
				case passwordStdin:
					v, err := readSecretLine(reader, "password: ")
					if err != nil {
						return err
					}
					login.Password = v
				case term.IsTerminal(int(os.Stdin.Fd())) && !jsonStdin:
					v, err := readSecretLine(reader, "password (empty to skip): ")
					if err != nil {
						return err
					}
					login.Password = v
				}
			}
			if totpVal != "" {
				login.TOTPSecret = totpVal
			} else if payload == nil || payload.totp() == nil {
				if totpStdin {
					v, err := readSecretLine(reader, "totp secret: ")
					if err != nil {
						return err
					}
					login.TOTPSecret = v
				}
			}
			if len(fieldFlags) > 0 {
				fields, err := parseFieldFlags(fieldFlags, reader, jsonStdin)
				if err != nil {
					return err
				}
				if login.Fields == nil {
					login.Fields = map[string]string{}
				}
				for k, v := range fields {
					login.Fields[k] = v
				}
			}

			var created *vault.Login
			if err := mutate(func(v *vault.Vault) (bool, error) {
				l, err := v.AddLogin(login)
				if err != nil {
					return false, err
				}
				created = l
				return true, nil
			}); err != nil {
				return err
			}
			if asJSON {
				return printLoginJSON(created)
			}
			fmt.Printf("added %s (%s)\n", created.Handle, created.Name)
			return nil
		},
	}
	c.Flags().StringVar(&handle, "handle", "", "login handle (default: generated vault_<12 hex>)")
	c.Flags().StringVar(&username, "username", "", "username")
	c.Flags().StringArrayVar(&origins, "origin", nil, "allowed origin, repeatable (https://app.example.com or https://*.example.com)")
	c.Flags().StringVar(&note, "note", "", "non-secret operational note")
	c.Flags().StringArrayVar(&tags, "tag", nil, "tag, repeatable")
	c.Flags().StringArrayVar(&fieldFlags, "field", nil, "extra secret field: KEY (prompt/stdin) or KEY=VALUE, repeatable")
	c.Flags().StringVar(&totpVal, "totp", "", "TOTP secret (raw Base32 or otpauth:// URI); prefer --totp-stdin")
	c.Flags().BoolVar(&passwordStdin, "password-stdin", false, "read the password from stdin (one line)")
	c.Flags().BoolVar(&totpStdin, "totp-stdin", false, "read the TOTP secret from stdin (one line)")
	c.Flags().BoolVar(&jsonStdin, "json-stdin", false, "read {name,handle,username,password,origins,totpSecret,fields,note,tags} JSON from stdin")
	c.Flags().BoolVar(&asJSON, "json", false, "print safe metadata JSON (no secret values)")
	return c
}

func loginLsCmd() *cobra.Command {
	var origin, query, agent string
	var asJSON bool
	c := &cobra.Command{
		Use:   "ls",
		Short: "List logins (handle, name, username, origins, has_password/has_totp, field keys; never values)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p := paths()
			v, err := vault.Open(p)
			if err != nil {
				return err
			}
			logins := v.MatchLogins(origin, query)
			// Always enforce agent policy (including [agents.default] when
			// ag == ""), matching login totp/resolve and MCP vault_list.
			cfg, err := config.Load(p.Config)
			if err != nil {
				return fmt.Errorf("config: %w", err)
			}
			ag := agentName(agent)
			filtered := make([]*vault.Login, 0, len(logins))
			for _, l := range logins {
				if cfg.Allowed(ag, l.Handle, l.Name) {
					filtered = append(filtered, l)
				}
			}
			logins = filtered
			if asJSON {
				metas := make([]loginMeta, 0, len(logins))
				for _, l := range logins {
					metas = append(metas, metaOfLogin(l))
				}
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(metas)
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "HANDLE\tNAME\tUSERNAME\tORIGINS\tHAS_PASSWORD\tHAS_TOTP\tFIELDS")
			for _, l := range logins {
				fields := make([]string, 0, len(l.Fields))
				for k := range l.Fields {
					fields = append(fields, k)
				}
				sort.Strings(fields)
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%v\t%v\t%s\n",
					l.Handle, l.Name, l.Username, strings.Join(l.Origins, ","), l.Password != "", strings.TrimSpace(l.TOTPSecret) != "", strings.Join(fields, ","))
			}
			tw.Flush()
			return nil
		},
	}
	c.Flags().StringVar(&origin, "origin", "", "only logins whose origins match this URL")
	c.Flags().StringVar(&query, "query", "", "only logins matching this text (handle/name/username/tags)")
	c.Flags().StringVar(&agent, "agent", "", "agent name for policies (default $KEYTWIG_AGENT); denied logins are hidden")
	c.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return c
}

func loginUpdateCmd() *cobra.Command {
	var name, username, passwordVal, note, totpVal string
	var origins, addOrigins, rmOrigins, tags, fieldFlags, rmFields []string
	var passwordStdin, totpStdin, clearTOTP, jsonStdin, asJSON bool
	c := &cobra.Command{
		Use:   "update <handle>",
		Short: "Update a login (--origin replaces all origins; --add-origin/--rm-origin adjust; --clear-totp removes the TOTP secret)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			handle := args[0]
			if jsonStdin && (passwordStdin || totpStdin) {
				return fmt.Errorf("--json-stdin cannot be combined with --password-stdin/--totp-stdin")
			}
			if cmd.Flags().Changed("password") && passwordStdin {
				return fmt.Errorf("--password and --password-stdin cannot be combined")
			}
			if clearTOTP && (cmd.Flags().Changed("totp") || totpStdin) {
				return fmt.Errorf("--clear-totp cannot be combined with --totp/--totp-stdin")
			}
			reader := bufio.NewReader(os.Stdin)
			var payload *loginPayload
			if jsonStdin {
				p, err := readLoginPayload()
				if err != nil {
					return err
				}
				payload = p
			}
			// Gather secrets before taking the vault lock, in stdin order:
			// password, TOTP, then --field values.
			var newPassword *string
			switch {
			case cmd.Flags().Changed("password"):
				v := passwordVal
				newPassword = &v
			case passwordStdin:
				v, err := readSecretLine(reader, "password: ")
				if err != nil {
					return err
				}
				newPassword = &v
			case payload != nil && payload.Password != nil:
				newPassword = payload.Password
			}
			var newTOTP *string // nil = untouched; non-nil "" = clear
			if clearTOTP {
				v := ""
				newTOTP = &v
			} else if cmd.Flags().Changed("totp") {
				v := totpVal
				newTOTP = &v
			} else if totpStdin {
				v, err := readSecretLine(reader, "totp secret: ")
				if err != nil {
					return err
				}
				newTOTP = &v
			} else if payload != nil && payload.totp() != nil {
				newTOTP = payload.totp()
			}
			fieldValues, err := parseFieldFlags(fieldFlags, reader, jsonStdin)
			if err != nil {
				return err
			}

			var updatedLogin *vault.Login
			if err := mutate(func(v *vault.Vault) (bool, error) {
				existing, ok := v.GetLogin(handle)
				if !ok {
					return false, fmt.Errorf("login %s not found", handle)
				}
				upd := existing.Clone()
				if payload != nil {
					if payload.Handle != nil && *payload.Handle != "" && *payload.Handle != handle {
						return false, fmt.Errorf("--json-stdin handle %q does not match %q", *payload.Handle, handle)
					}
					if payload.Name != nil {
						upd.Name = *payload.Name
					}
					if payload.Username != nil {
						upd.Username = *payload.Username
					}
					if payload.Origins != nil {
						normalized, nerr := normalizeOriginsList(*payload.Origins)
						if nerr != nil {
							return false, nerr
						}
						upd.Origins = normalized
					}
					if payload.Fields != nil {
						// --json-stdin fields replace (not merge): an empty
						// object clears all fields, omitted keys are dropped.
						// Any CLI --rm-field/--field flags apply afterwards.
						upd.Fields = make(map[string]string, len(*payload.Fields))
						for k, val := range *payload.Fields {
							if val != "" {
								upd.Fields[k] = val
							}
						}
					}
					if payload.Note != nil {
						upd.Note = *payload.Note
					}
					if payload.Tags != nil {
						upd.Tags = append([]string{}, (*payload.Tags)...)
					}
				}
				if cmd.Flags().Changed("name") {
					upd.Name = name
				}
				if cmd.Flags().Changed("username") {
					upd.Username = username
				}
				if cmd.Flags().Changed("note") {
					upd.Note = note
				}
				if newPassword != nil {
					upd.Password = *newPassword
				}
				if newTOTP != nil {
					upd.TOTPSecret = *newTOTP
				}
				if cmd.Flags().Changed("origin") {
					normalized, nerr := normalizeOriginsList(origins)
					if nerr != nil {
						return false, nerr
					}
					upd.Origins = normalized
				}
				// Normalize newly supplied origins (payload, --origin and
				// --add-origin alike) before comparing rmOrigins, so e.g. a
				// payload origin HTTPS://App.Example.com:443/ matches
				// --rm-origin https://app.example.com, and an origin both
				// added and removed in one invocation is removed.
				{
					normalizedAdds, nerr := normalizeOriginsList(addOrigins)
					if nerr != nil {
						return false, nerr
					}
					upd.Origins = append(upd.Origins, normalizedAdds...)
					normalized, nerr := normalizeOriginsList(upd.Origins)
					if nerr != nil {
						return false, nerr
					}
					upd.Origins = normalized
				}
				for _, r := range rmOrigins {
					n, err := vault.NormalizeOrigin(r)
					if err != nil {
						return false, err
					}
					kept := make([]string, 0, len(upd.Origins))
					for _, o := range upd.Origins {
						if o != n {
							kept = append(kept, o)
						}
					}
					upd.Origins = kept
				}
				if cmd.Flags().Changed("tag") {
					upd.Tags = append([]string{}, tags...)
				}
				for _, k := range rmFields {
					delete(upd.Fields, strings.TrimSpace(k))
				}
				if len(fieldValues) > 0 {
					if upd.Fields == nil {
						upd.Fields = map[string]string{}
					}
					for k, val := range fieldValues {
						upd.Fields[k] = val
					}
				}
				l, err := v.ReplaceLogin(handle, upd)
				if err != nil {
					return false, err
				}
				updatedLogin = l
				return true, nil
			}); err != nil {
				return err
			}
			if asJSON {
				return printLoginJSON(updatedLogin)
			}
			fmt.Printf("updated %s (%s)\n", updatedLogin.Handle, updatedLogin.Name)
			return nil
		},
	}
	c.Flags().StringVar(&name, "name", "", "new human label")
	c.Flags().StringVar(&username, "username", "", "new username")
	c.Flags().StringVar(&passwordVal, "password", "", "new password (prefer --password-stdin)")
	c.Flags().BoolVar(&passwordStdin, "password-stdin", false, "read the new password from stdin (one line)")
	c.Flags().StringArrayVar(&origins, "origin", nil, "replace all origins, repeatable")
	c.Flags().StringArrayVar(&addOrigins, "add-origin", nil, "add an origin, repeatable")
	c.Flags().StringArrayVar(&rmOrigins, "rm-origin", nil, "remove an origin, repeatable")
	c.Flags().StringVar(&totpVal, "totp", "", "new TOTP secret (raw Base32 or otpauth:// URI); prefer --totp-stdin")
	c.Flags().BoolVar(&totpStdin, "totp-stdin", false, "read the new TOTP secret from stdin (one line)")
	c.Flags().BoolVar(&clearTOTP, "clear-totp", false, "remove the TOTP secret")
	c.Flags().StringArrayVar(&fieldFlags, "field", nil, "set a secret field: KEY (prompt/stdin) or KEY=VALUE, repeatable")
	c.Flags().StringArrayVar(&rmFields, "rm-field", nil, "remove a secret field, repeatable")
	c.Flags().StringVar(&note, "note", "", "new non-secret note")
	c.Flags().StringArrayVar(&tags, "tag", nil, "replace all tags, repeatable")
	c.Flags().BoolVar(&jsonStdin, "json-stdin", false, "read a JSON payload ({name,username,password,origins,totpSecret,fields,note,tags}) from stdin")
	c.Flags().BoolVar(&asJSON, "json", false, "print safe metadata JSON (no secret values)")
	return c
}

func loginRmCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "rm <handle>",
		Short: "Delete a login credential",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			handle := args[0]
			var deleted bool
			if err := mutate(func(v *vault.Vault) (bool, error) {
				deleted = v.DeleteLogin(handle)
				if !deleted {
					return false, fmt.Errorf("login %s not found", handle)
				}
				return true, nil
			}); err != nil {
				return err
			}
			fmt.Println("deleted", handle)
			return nil
		},
	}
}

func loginTotpCmd() *cobra.Command {
	var asJSON bool
	var agent string
	c := &cobra.Command{
		Use:   "totp <handle>",
		Short: "Print the current TOTP code and seconds until it rolls over (local user only; agents are blocked by the hook)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			handle := args[0]
			p := paths()
			v, err := vault.Open(p)
			if err != nil {
				return err
			}
			login, ok := v.GetLogin(handle)
			if !ok {
				return fmt.Errorf("login %s not found", handle)
			}
			cfg, err := config.Load(p.Config)
			if err != nil {
				return fmt.Errorf("config: %w", err)
			}
			ag := agentName(agent)
			if !cfg.Allowed(ag, handle, login.Name) {
				return fmt.Errorf("login %s is not allowed for agent %q (config.toml [agents])", handle, ag)
			}
			if strings.TrimSpace(login.TOTPSecret) == "" {
				return fmt.Errorf("login %s has no TOTP secret", handle)
			}
			code, remaining, err := vault.CurrentTOTP(login.TOTPSecret)
			if err != nil {
				return err
			}
			_ = audit.Append(p.Audit, audit.Event{
				Time:       time.Now().UTC(),
				Mode:       "totp",
				Agent:      ag,
				Command:    audit.RedactCommand("login totp "+handle, v.RedactValues()),
				Injected:   []string{"vault:" + handle + ".totp"},
				ExitCode:   0,
				Redactions: 0,
			})
			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]any{"handle": handle, "code": code, "remaining": remaining})
			}
			fmt.Printf("%s %d\n", code, remaining)
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	c.Flags().StringVar(&agent, "agent", "", "agent name for policies (default $KEYTWIG_AGENT)")
	return c
}

func originHostname(raw string) string {
	if u, err := url.Parse(strings.TrimSpace(raw)); err == nil {
		return u.Hostname()
	}
	return ""
}

// loginResolveCmd is the trusted local browser-fill bridge: only the user's
// browser engine (vise) runs it, never agents (the PreToolUse hook blocks
// `keytwig login resolve` in shells). It policy-checks the agent, requires a
// strict origin match, audits metadata only, and writes the raw field value
// to stdout with no newline or extra text.
func loginResolveCmd() *cobra.Command {
	var handle, origin, field, agent string
	c := &cobra.Command{
		Use:   "resolve",
		Short: "Browser-fill bridge: print one login field to stdout if agent policy and origin allow it (trusted local use only)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(handle) == "" {
				return fmt.Errorf("--handle is required")
			}
			if strings.TrimSpace(origin) == "" {
				return fmt.Errorf("--origin is required")
			}
			if strings.TrimSpace(field) == "" {
				return fmt.Errorf("--field is required (username|password|totp|field:KEY)")
			}
			p := paths()
			v, err := vault.Open(p)
			if err != nil {
				return err
			}
			login, ok := v.GetLogin(handle)
			if !ok {
				return fmt.Errorf("login %s not found", handle)
			}
			cfg, err := config.Load(p.Config)
			if err != nil {
				return fmt.Errorf("config: %w", err)
			}
			ag := agentName(agent)
			if !cfg.Allowed(ag, handle, login.Name) {
				return fmt.Errorf("login %s is not allowed for agent %q (config.toml [agents])", handle, ag)
			}
			if !vault.MatchOrigin(origin, login.Origins) {
				return fmt.Errorf("origin %q does not match login %s origins", originHostname(origin), handle)
			}
			value, err := login.FieldValue(field)
			if err != nil {
				return err
			}
			ref := handle + "." + field
			if strings.HasPrefix(field, "field:") {
				ref = handle + ".field." + strings.TrimPrefix(field, "field:")
			}
			summary := fmt.Sprintf("login resolve handle=%s field=%s origin=%s agent=%s", handle, field, originHostname(origin), ag)
			_ = audit.Append(p.Audit, audit.Event{
				Time:       time.Now().UTC(),
				Mode:       "browser-fill",
				Agent:      ag,
				Command:    audit.RedactCommand(summary, v.RedactValues()),
				Injected:   []string{"vault:" + ref},
				ExitCode:   0,
				Redactions: 0,
			})
			_, _ = fmt.Fprint(os.Stdout, value)
			return nil
		},
	}
	c.Flags().StringVar(&handle, "handle", "", "login handle (required)")
	c.Flags().StringVar(&origin, "origin", "", "page URL whose origin must match the login (required)")
	c.Flags().StringVar(&field, "field", "", "field to fill: username|password|totp|field:KEY (required)")
	c.Flags().StringVar(&agent, "agent", "", "agent name for policies (default $KEYTWIG_AGENT)")
	return c
}
