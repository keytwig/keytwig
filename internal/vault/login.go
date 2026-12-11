package vault

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Login is one site/app credential held in the vault: a username/password
// pair bound to origins, an optional TOTP secret, and extra secret fields.
// Secret values (Password, TOTPSecret, Fields) live only inside the encrypted
// vault and are never returned by list/metadata surfaces.
type Login struct {
	Handle     string            `json:"handle"`
	Name       string            `json:"name"`
	Username   string            `json:"username,omitempty"`
	Password   string            `json:"password,omitempty"`
	Origins    []string          `json:"origins"`
	TOTPSecret string            `json:"totpSecret,omitempty"`
	Fields     map[string]string `json:"fields,omitempty"`
	Note       string            `json:"note,omitempty"`
	Tags       []string          `json:"tags,omitempty"`
	Created    time.Time         `json:"created"`
	Updated    time.Time         `json:"updated"`
}

var (
	handleRe   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	fieldKeyRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

func cloneLogin(l *Login) *Login {
	if l == nil {
		return nil
	}
	out := *l
	if l.Origins != nil {
		out.Origins = append([]string{}, l.Origins...)
	}
	if l.Tags != nil {
		out.Tags = append([]string{}, l.Tags...)
	}
	if l.Fields != nil {
		out.Fields = make(map[string]string, len(l.Fields))
		for k, v := range l.Fields {
			out.Fields[k] = v
		}
	}
	return &out
}

// Clone returns a deep copy of the login.
func (l *Login) Clone() *Login { return cloneLogin(l) }

// validateLogin normalizes l in place (origins, tags, trimmed labels) and
// validates every field, including the TOTP secret when present.
func validateLogin(l *Login) error {
	l.Name = strings.TrimSpace(l.Name)
	if l.Name == "" {
		return fmt.Errorf("login name is required")
	}
	l.Handle = strings.TrimSpace(l.Handle)
	if l.Handle != "" && !handleRe.MatchString(l.Handle) {
		return fmt.Errorf("invalid login handle %q: use 1-64 letters, digits, '.', '_' or '-', starting alphanumeric", l.Handle)
	}
	l.Username = strings.TrimSpace(l.Username)
	l.Note = strings.TrimSpace(l.Note)
	l.TOTPSecret = strings.TrimSpace(l.TOTPSecret)
	if l.TOTPSecret != "" {
		if err := ValidateTOTPSecret(l.TOTPSecret); err != nil {
			return err
		}
	}
	origins := make([]string, 0, len(l.Origins))
	seenOrigin := map[string]bool{}
	for _, o := range l.Origins {
		n, err := NormalizeOrigin(o)
		if err != nil {
			return err
		}
		if !seenOrigin[n] {
			seenOrigin[n] = true
			origins = append(origins, n)
		}
	}
	l.Origins = origins
	if l.Fields != nil {
		fields := make(map[string]string, len(l.Fields))
		for k, v := range l.Fields {
			kk := strings.TrimSpace(k)
			if !fieldKeyRe.MatchString(kk) {
				// Never echo the offending key: it may contain "=" or ":"
				// followed by a secret value (e.g. from --field PIN:secret).
				return fmt.Errorf("invalid login field key")
			}
			fields[kk] = v
		}
		l.Fields = fields
	}
	if l.Tags != nil {
		tags := make([]string, 0, len(l.Tags))
		seenTag := map[string]bool{}
		for _, t := range l.Tags {
			t = strings.TrimSpace(t)
			if t == "" || seenTag[t] {
				continue
			}
			seenTag[t] = true
			tags = append(tags, t)
		}
		l.Tags = tags
	}
	return nil
}

func generateHandle() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "vault_" + hex.EncodeToString(b[:]), nil
}

// ParseLoginRef splits HANDLE.field references such as "gh1.password",
// "gh1.totp" or "gh1.field.PIN" into handle and field. The field is
// "username", "password", "totp" or "field:KEY".
func ParseLoginRef(ref string) (handle, field string, err error) {
	s := strings.TrimSpace(ref)
	var h, f string
	switch {
	case strings.HasSuffix(s, ".username"):
		h, f = strings.TrimSuffix(s, ".username"), "username"
	case strings.HasSuffix(s, ".password"):
		h, f = strings.TrimSuffix(s, ".password"), "password"
	case strings.HasSuffix(s, ".totp"):
		h, f = strings.TrimSuffix(s, ".totp"), "totp"
	default:
		if i := strings.LastIndex(s, ".field."); i > 0 {
			h, f = s[:i], "field:"+s[i+len(".field."):]
		}
	}
	if h == "" || f == "" {
		return "", "", fmt.Errorf("invalid login reference %q: expected HANDLE.username, HANDLE.password, HANDLE.totp or HANDLE.field.KEY", ref)
	}
	if !handleRe.MatchString(h) {
		return "", "", fmt.Errorf("invalid login handle %q", h)
	}
	if strings.HasPrefix(f, "field:") && !fieldKeyRe.MatchString(strings.TrimPrefix(f, "field:")) {
		return "", "", fmt.Errorf("invalid login field key in %q", ref)
	}
	return h, f, nil
}

// FieldValue resolves one field of the login: "username", "password",
// "totp" (computed live) or "field:KEY".
func (l *Login) FieldValue(field string) (string, error) {
	label := l.Handle
	if label == "" {
		label = l.Name
	}
	switch {
	case field == "username":
		if l.Username == "" {
			return "", fmt.Errorf("login %s has no username", label)
		}
		return l.Username, nil
	case field == "password":
		if l.Password == "" {
			return "", fmt.Errorf("login %s has no password", label)
		}
		return l.Password, nil
	case field == "totp":
		if strings.TrimSpace(l.TOTPSecret) == "" {
			return "", fmt.Errorf("login %s has no TOTP secret", label)
		}
		code, _, err := CurrentTOTP(l.TOTPSecret)
		if err != nil {
			return "", err
		}
		return code, nil
	case strings.HasPrefix(field, "field:"):
		key := strings.TrimPrefix(field, "field:")
		if v, ok := l.Fields[key]; ok {
			return v, nil
		}
		return "", fmt.Errorf("login %s has no field %q", label, key)
	default:
		return "", fmt.Errorf("unknown login field %q (use username, password, totp or field:KEY)", field)
	}
}

// ResolveField is an alias for FieldValue.
func (l *Login) ResolveField(field string) (string, error) { return l.FieldValue(field) }

func (v *Vault) ensureLogins() {
	if v.f.Logins == nil {
		v.f.Logins = map[string]*Login{}
	}
}

// AddLogin validates and stores a new login. An empty Handle gets a generated
// vault_<12 hex> handle. Returns a copy of the stored login.
func (v *Vault) AddLogin(l *Login) (*Login, error) {
	if l == nil {
		return nil, fmt.Errorf("login is required")
	}
	v.ensureLogins()
	cp := cloneLogin(l)
	if err := validateLogin(cp); err != nil {
		return nil, err
	}
	if cp.Handle == "" {
		for attempts := 0; attempts < 16; attempts++ {
			h, err := generateHandle()
			if err != nil {
				return nil, err
			}
			if _, taken := v.f.Logins[h]; !taken {
				cp.Handle = h
				break
			}
			if attempts == 15 {
				return nil, fmt.Errorf("cannot generate a unique login handle")
			}
		}
	}
	if _, exists := v.f.Logins[cp.Handle]; exists {
		return nil, fmt.Errorf("login handle %q already exists", cp.Handle)
	}
	now := time.Now().UTC()
	cp.Created = now
	cp.Updated = now
	v.f.Logins[cp.Handle] = cp
	return cloneLogin(cp), nil
}

// ReplaceLogin stores upd as the full new state of the login at handle
// (only Created is preserved). Use it when a field must be cleared.
func (v *Vault) ReplaceLogin(handle string, upd *Login) (*Login, error) {
	if upd == nil {
		return nil, fmt.Errorf("login is required")
	}
	v.ensureLogins()
	existing, ok := v.f.Logins[handle]
	if !ok {
		return nil, fmt.Errorf("login %s not found", handle)
	}
	cp := cloneLogin(upd)
	if cp.Handle != "" && cp.Handle != handle {
		return nil, fmt.Errorf("login handle cannot be changed (%q -> %q)", handle, cp.Handle)
	}
	cp.Handle = handle
	cp.Created = existing.Created
	if err := validateLogin(cp); err != nil {
		return nil, err
	}
	cp.Updated = time.Now().UTC()
	v.f.Logins[handle] = cp
	return cloneLogin(cp), nil
}

// UpdateLogin overlays the non-zero fields of upd onto the login at handle:
// scalar fields replace when non-empty; Origins/Fields/Tags replace when
// non-nil (an empty non-nil slice/map clears them). To clear a scalar field
// such as the TOTP secret, use ReplaceLogin.
func (v *Vault) UpdateLogin(handle string, upd *Login) (*Login, error) {
	if upd == nil {
		return nil, fmt.Errorf("login is required")
	}
	v.ensureLogins()
	existing, ok := v.f.Logins[handle]
	if !ok {
		return nil, fmt.Errorf("login %s not found", handle)
	}
	merged := cloneLogin(existing)
	if upd.Name != "" {
		merged.Name = upd.Name
	}
	if upd.Username != "" {
		merged.Username = upd.Username
	}
	if upd.Password != "" {
		merged.Password = upd.Password
	}
	if upd.Origins != nil {
		merged.Origins = append([]string{}, upd.Origins...)
	}
	if upd.TOTPSecret != "" {
		merged.TOTPSecret = upd.TOTPSecret
	}
	if upd.Fields != nil {
		merged.Fields = make(map[string]string, len(upd.Fields))
		for k, val := range upd.Fields {
			merged.Fields[k] = val
		}
	}
	if upd.Note != "" {
		merged.Note = upd.Note
	}
	if upd.Tags != nil {
		merged.Tags = append([]string{}, upd.Tags...)
	}
	return v.ReplaceLogin(handle, merged)
}

// GetLogin returns a copy of the login at handle.
func (v *Vault) GetLogin(handle string) (*Login, bool) {
	v.ensureLogins()
	l, ok := v.f.Logins[handle]
	if !ok {
		return nil, false
	}
	return cloneLogin(l), true
}

// DeleteLogin removes the login at handle. Returns false when absent.
func (v *Vault) DeleteLogin(handle string) bool {
	v.ensureLogins()
	if _, ok := v.f.Logins[handle]; !ok {
		return false
	}
	delete(v.f.Logins, handle)
	return true
}

// ListLogins returns copies of all logins, sorted by handle.
func (v *Vault) ListLogins() []*Login {
	v.ensureLogins()
	handles := make([]string, 0, len(v.f.Logins))
	for h := range v.f.Logins {
		handles = append(handles, h)
	}
	sort.Strings(handles)
	out := make([]*Login, 0, len(handles))
	for _, h := range handles {
		out = append(out, cloneLogin(v.f.Logins[h]))
	}
	return out
}

// MatchLogins filters logins by origin (fail-closed via MatchOrigin) and by a
// case-insensitive query over handle, name, username and tags. Empty rawURL
// disables the origin filter; empty query disables the text filter.
func (v *Vault) MatchLogins(rawURL, query string) []*Login {
	out := make([]*Login, 0)
	q := strings.ToLower(strings.TrimSpace(query))
	for _, l := range v.ListLogins() {
		if strings.TrimSpace(rawURL) != "" && !MatchOrigin(rawURL, l.Origins) {
			continue
		}
		if q != "" {
			hay := []string{l.Handle, l.Name, l.Username}
			hay = append(hay, l.Tags...)
			matched := false
			for _, h := range hay {
				if strings.Contains(strings.ToLower(h), q) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		out = append(out, l)
	}
	return out
}

// RedactValues returns every value that must never appear in output: the env
// secrets of Values() plus each login's password, TOTP secret (as stored and
// normalized), extra field values, and the live TOTP code. Values() and
// Env()/Names() keep their env-only semantics.
func (v *Vault) RedactValues() map[string]string {
	out := v.Values()
	v.ensureLogins()
	for handle, l := range v.f.Logins {
		if l == nil {
			continue
		}
		if l.Password != "" {
			out[handle+".password"] = l.Password
		}
		if l.Username != "" && l.Password != "" {
			out[handle+".basicAuth"] = l.Username + ":" + l.Password
		}
		if strings.TrimSpace(l.TOTPSecret) != "" {
			out[handle+".totpSecret"] = l.TOTPSecret
			if p, err := parseTOTPSecret(l.TOTPSecret); err == nil {
				if p.secretB != "" {
					out[handle+".totpSecretKey"] = p.secretB
					if unpadded := strings.TrimRight(p.secretB, "="); len(unpadded) >= 6 {
						out[handle+".totpSecretKeyUnpadded"] = unpadded
					}
				}
				if code, _, err := CurrentTOTP(l.TOTPSecret); err == nil {
					out[handle+".totp"] = code
				}
			}
		}
		for k, val := range l.Fields {
			if val != "" {
				out[handle+".field."+k] = val
			}
		}
	}
	return out
}
