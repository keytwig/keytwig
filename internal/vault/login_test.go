package vault

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

const (
	testTOTPRaw    = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"                                                                         // "12345678901234567890"
	testTOTPSHA256 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA===="                                                 // "12345678901234567890123456789012"
	testTOTPSHA512 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=" // 64-byte seed
)

func loginTestVault(t *testing.T) (*Vault, Paths) {
	t.Helper()
	p := testPaths(t)
	if _, err := Init(p, ModeFile, nil); err != nil {
		t.Fatal(err)
	}
	v, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	return v, p
}

func TestLoginCRUDAndValidation(t *testing.T) {
	v, p := loginTestVault(t)
	created, err := v.AddLogin(&Login{
		Name:       " GitHub ",
		Username:   "alice",
		Password:   "gh-pass-secret-1",
		Origins:    []string{"HTTPS://GitHub.com:443/login?x=1", "https://*.example.com/path"},
		TOTPSecret: testTOTPRaw,
		Fields:     map[string]string{"PIN": "pin-123456"},
		Tags:       []string{" work ", "work", ""},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^vault_[0-9a-f]{12}$`).MatchString(created.Handle) {
		t.Fatalf("generated handle = %q", created.Handle)
	}
	if created.Name != "GitHub" || len(created.Tags) != 1 || created.Tags[0] != "work" {
		t.Fatalf("normalization lost: %+v", created)
	}
	if len(created.Origins) != 2 || created.Origins[0] != "https://github.com" || created.Origins[1] != "https://*.example.com" {
		t.Fatalf("origins not normalized: %v", created.Origins)
	}
	if created.Created.IsZero() || created.Updated.IsZero() {
		t.Fatal("timestamps not set")
	}
	handle := created.Handle
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := v2.GetLogin(handle)
	if !ok || got.Password != "gh-pass-secret-1" || got.Fields["PIN"] != "pin-123456" {
		t.Fatalf("login did not persist: %+v ok=%v", got, ok)
	}

	// Duplicate and invalid logins are rejected and not stored.
	if _, err := v2.AddLogin(&Login{Handle: handle, Name: "dup"}); err == nil {
		t.Fatal("duplicate handle accepted")
	}
	for name, bad := range map[string]*Login{
		"no name":      {Handle: "x1"},
		"bad handle":   {Handle: "-bad", Name: "x"},
		"space handle": {Handle: "bad handle", Name: "x"},
		"http origin":  {Handle: "x2", Name: "x", Origins: []string{"http://example.com"}},
		"bad totp":     {Handle: "x3", Name: "x", TOTPSecret: "not!base32!"},
		"bad field":    {Handle: "x4", Name: "x", Fields: map[string]string{"bad key": "v"}},
	} {
		if _, err := v2.AddLogin(bad); err == nil {
			t.Fatalf("%s: invalid login accepted", name)
		}
	}
	if len(v2.ListLogins()) != 1 {
		t.Fatalf("invalid logins were stored: %v", v2.ListLogins())
	}

	// Explicit handle, sorted listing.
	if _, err := v2.AddLogin(&Login{Handle: "aws1", Name: "AWS"}); err != nil {
		t.Fatal(err)
	}
	list := v2.ListLogins()
	if len(list) != 2 || list[0].Handle != "aws1" || list[1].Handle != handle {
		t.Fatalf("list not sorted by handle: %+v", list)
	}

	// UpdateLogin overlays non-zero fields and preserves the rest.
	upd, err := v2.UpdateLogin(handle, &Login{Password: "new-pass-secret-2"})
	if err != nil {
		t.Fatal(err)
	}
	if upd.Password != "new-pass-secret-2" || upd.Username != "alice" || upd.Name != "GitHub" {
		t.Fatalf("merge update lost fields: %+v", upd)
	}
	if _, err := v2.UpdateLogin("nope", &Login{Name: "x"}); err == nil {
		t.Fatal("update of unknown login accepted")
	}

	// ReplaceLogin clears fields (TOTP secret here).
	cur, _ := v2.GetLogin(handle)
	cur.TOTPSecret = ""
	if _, err := v2.ReplaceLogin(handle, cur); err != nil {
		t.Fatal(err)
	}
	cur, _ = v2.GetLogin(handle)
	if cur.TOTPSecret != "" {
		t.Fatal("ReplaceLogin did not clear TOTP secret")
	}
	if _, err := cur.FieldValue("totp"); err == nil {
		t.Fatal("totp field resolved without a secret")
	}

	// Delete.
	if !v2.DeleteLogin("aws1") || v2.DeleteLogin("aws1") {
		t.Fatal("delete semantics wrong")
	}
	if _, ok := v2.GetLogin("aws1"); ok {
		t.Fatal("deleted login still readable")
	}
}

func TestLoginFieldValueAndParseRef(t *testing.T) {
	l := &Login{
		Handle: "gh1", Name: "GitHub", Username: "alice", Password: "pw-secret",
		TOTPSecret: testTOTPRaw, Fields: map[string]string{"PIN": "pin-value"},
	}
	if v, err := l.FieldValue("username"); err != nil || v != "alice" {
		t.Fatalf("username = %q err=%v", v, err)
	}
	if v, err := l.FieldValue("password"); err != nil || v != "pw-secret" {
		t.Fatalf("password = %q err=%v", v, err)
	}
	code, _, err := CurrentTOTP(testTOTPRaw)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := l.FieldValue("totp"); err != nil || v != code {
		t.Fatalf("totp = %q want %q err=%v", v, code, err)
	}
	if v, err := l.FieldValue("field:PIN"); err != nil || v != "pin-value" {
		t.Fatalf("field:PIN = %q err=%v", v, err)
	}
	for _, bad := range []string{"field:NOPE", "bogus", ""} {
		if _, err := l.FieldValue(bad); err == nil {
			t.Fatalf("field %q resolved unexpectedly", bad)
		}
	}

	for ref, want := range map[string][2]string{
		"gh1.password":       {"gh1", "password"},
		"gh1.username":       {"gh1", "username"},
		"my.handle.totp":     {"my.handle", "totp"},
		"gh1.field.PIN":      {"gh1", "field:PIN"},
		"gh1.field.my_key-1": {"gh1", "field:my_key-1"},
	} {
		wantHandle, wantField := want[0], want[1]
		h, f, err := ParseLoginRef(ref)
		if err != nil || h != wantHandle || f != wantField {
			t.Fatalf("ParseLoginRef(%q) = %q,%q,%v", ref, h, f, err)
		}
	}
	for _, bad := range []string{"gh1", "gh1.unknown", ".password", "gh1.field.", "bad handle.password", ""} {
		if _, _, err := ParseLoginRef(bad); err == nil {
			t.Fatalf("ParseLoginRef(%q) accepted", bad)
		}
	}
}

func TestMatchLogins(t *testing.T) {
	v, _ := loginTestVault(t)
	must := func(l *Login) {
		if _, err := v.AddLogin(l); err != nil {
			t.Fatal(err)
		}
	}
	must(&Login{Handle: "gh1", Name: "GitHub", Username: "alice", Origins: []string{"https://github.com", "https://*.example.com"}, Tags: []string{"work"}})
	must(&Login{Handle: "aws1", Name: "AWS", Username: "bob", Origins: []string{"https://aws.amazon.com"}})
	must(&Login{Handle: "none1", Name: "NoOrigin", Username: "carol", Tags: []string{"personal"}})

	handles := func(ls []*Login) []string {
		out := []string{}
		for _, l := range ls {
			out = append(out, l.Handle)
		}
		return out
	}
	cases := []struct {
		url, query string
		want       string // comma-joined handles
	}{
		{"https://github.com/login", "", "gh1"},
		{"https://app.example.com/x", "", "gh1"},
		{"https://example.com", "", ""}, // apex does not match wildcard
		{"https://evil.example.org", "", ""},
		{"https://aws.amazon.com/", "", "aws1"},
		{"", "ALI", "gh1"},
		{"", "personal", "none1"},
		{"https://github.com", "aws", ""},
		{"", "", "aws1,gh1,none1"},
	}
	for _, tc := range cases {
		got := strings.Join(handles(v.MatchLogins(tc.url, tc.query)), ",")
		if got != tc.want {
			t.Fatalf("MatchLogins(%q,%q) = %q want %q", tc.url, tc.query, got, tc.want)
		}
	}
}

func TestRedactValuesIncludeLoginsValuesStayEnvOnly(t *testing.T) {
	v, _ := loginTestVault(t)
	v.Set("ENV_KEY", "env-secret-123", "test")
	if _, err := v.AddLogin(&Login{
		Handle: "h1", Name: "svc", Username: "alice", Password: "pass-secret-123",
		TOTPSecret: testTOTPRaw, Fields: map[string]string{"PIN": "pin-secret-123"},
	}); err != nil {
		t.Fatal(err)
	}
	vals := v.RedactValues()
	if vals["ENV_KEY"] != "env-secret-123" {
		t.Fatal("env secret missing from RedactValues")
	}
	if vals["h1.password"] != "pass-secret-123" || vals["h1.totpSecret"] != testTOTPRaw || vals["h1.field.PIN"] != "pin-secret-123" {
		t.Fatalf("login secrets missing from RedactValues: %v", vals)
	}
	code, _, err := CurrentTOTP(testTOTPRaw)
	if err != nil {
		t.Fatal(err)
	}
	if vals["h1.totp"] != code {
		t.Fatalf("live TOTP code missing from RedactValues: %q want %q", vals["h1.totp"], code)
	}
	// Values()/Env()/Names() keep env-only semantics.
	for name, val := range v.Values() {
		if name != "ENV_KEY" || val != "env-secret-123" {
			t.Fatalf("Values() leaked login data: %s=%q", name, val)
		}
	}
	if len(v.Names()) != 1 || len(v.Env()) != 1 {
		t.Fatalf("Names/Env changed by logins: %v %v", v.Names(), v.Env())
	}
}

func TestLegacyV1VaultWithoutLoginsOpens(t *testing.T) {
	p := testPaths(t)
	if _, err := Init(p, ModeFile, nil); err != nil {
		t.Fatal(err)
	}
	v0, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	legacy := []byte(`{"version":1,"secrets":{"OLD_KEY":{"value":"legacy-secret-123","kind":"","created":"2024-01-01T00:00:00Z","updated":"2024-01-01T00:00:00Z"}},"projects":{}}`)
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, v0.id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(legacy); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.Vault, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	v, err := Open(p)
	if err != nil {
		t.Fatalf("legacy v1 vault without logins did not open: %v", err)
	}
	if s, ok := v.Get("OLD_KEY"); !ok || s.Value != "legacy-secret-123" {
		t.Fatalf("legacy secret lost: %+v ok=%v", s, ok)
	}
	if v.f.Logins == nil {
		t.Fatal("Logins not initialized on open")
	}
	if got := v.ListLogins(); len(got) != 0 {
		t.Fatalf("legacy vault gained logins: %v", got)
	}
	// Saving and reopening keeps both the legacy secret and new logins.
	if _, err := v.AddLogin(&Login{Handle: "new1", Name: "New", Password: "new-login-secret"}); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := v2.Get("OLD_KEY"); !ok || s.Value != "legacy-secret-123" {
		t.Fatal("legacy secret lost after save/reopen")
	}
	if l, ok := v2.GetLogin("new1"); !ok || l.Password != "new-login-secret" {
		t.Fatal("new login lost after save/reopen")
	}
}

func TestNormalizeOrigin(t *testing.T) {
	valid := map[string]string{
		"HTTPS://App.Example.COM:443/path?q=1#frag": "https://app.example.com",
		"https://example.com:0443/":                 "https://example.com",
		"http://localhost:080/x":                    "http://localhost",
		"https://example.com:8443/login":            "https://example.com:8443",
		"http://localhost:3000/x":                   "http://localhost:3000",
		"http://127.0.0.1:8080":                     "http://127.0.0.1:8080",
		"http://[::1]:8080/path":                    "http://[::1]:8080",
		"https://[::1]:443/":                        "https://[::1]",
		"https://*.Example.com:443/foo":             "https://*.example.com",
		"https://example.com.":                      "https://example.com",
	}
	for raw, want := range valid {
		got, err := NormalizeOrigin(raw)
		if err != nil || got != want {
			t.Fatalf("NormalizeOrigin(%q) = %q err=%v want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{
		"", "example.com", "ftp://example.com", "http://app.example.com",
		"http://*.example.com", "https://user:pass@example.com",
		"https://exa mple.com", "https://*.com", "https://*example.com",
		"https://example.com:99999", "https://-bad.com",
	} {
		if got, err := NormalizeOrigin(raw); err == nil {
			t.Fatalf("NormalizeOrigin(%q) = %q, want error", raw, got)
		}
	}
}

func TestMatchOrigin(t *testing.T) {
	cases := []struct {
		url     string
		allowed []string
		want    bool
	}{
		{"https://app.example.com/page?q=1", []string{"https://*.example.com"}, true},
		{"https://a.b.example.com/", []string{"https://*.example.com"}, true},
		{"https://example.com/", []string{"https://*.example.com"}, false},
		{"https://evil-example.com/", []string{"https://*.example.com"}, false},
		{"https://example.com.evil.com/", []string{"https://*.example.com"}, false},
		{"http://app.example.com/", []string{"https://*.example.com"}, false},
		{"https://app.example.com:8443/", []string{"https://*.example.com"}, false},
		{"https://app.example.com:443/", []string{"https://*.example.com"}, true},
		{"https://APP.Example.COM/", []string{"https://app.example.com"}, true},
		{"https://example.com/", []string{"https://example.com", "https://*.example.com"}, true},
		{"http://localhost:3000/x", []string{"http://localhost:3000"}, true},
		{"http://localhost:3001/x", []string{"http://localhost:3000"}, false},
		{"http://[::1]:8080/x", []string{"http://[::1]:8080"}, true},
		{"https://[::1]/x", []string{"https://[::1]"}, true},
		{"https://github.com/login", nil, false},
		{"https://github.com/login", []string{}, false},
		{"not a url", []string{"https://github.com"}, false},
	}
	for _, tc := range cases {
		if got := MatchOrigin(tc.url, tc.allowed); got != tc.want {
			t.Fatalf("MatchOrigin(%q, %v) = %v want %v", tc.url, tc.allowed, got, tc.want)
		}
	}
}

func TestTOTP_RFC6238Vectors(t *testing.T) {
	// RFC 6238 Appendix B test vectors (8-digit codes), computed independently.
	secrets := map[string]string{"SHA1": testTOTPRaw, "SHA256": testTOTPSHA256, "SHA512": testTOTPSHA512}
	rows := []struct {
		at                   int64
		sha1, sha256, sha512 string
	}{
		{59, "94287082", "46119246", "90693936"},
		{1111111109, "07081804", "68084774", "25091201"},
		{1111111111, "14050471", "67062674", "99943326"},
		{1234567890, "89005924", "91819424", "93441116"},
	}
	for _, row := range rows {
		at := time.Unix(row.at, 0).UTC()
		for alg, want := range map[string]string{"SHA1": row.sha1, "SHA256": row.sha256, "SHA512": row.sha512} {
			uri := "otpauth://totp/Test?secret=" + secrets[alg] + "&digits=8&period=30&algorithm=" + alg
			code, remaining, err := TOTPAt(uri, at)
			if err != nil {
				t.Fatalf("%s at %d: %v", alg, row.at, err)
			}
			if code != want {
				t.Fatalf("%s at %d = %s want %s", alg, row.at, code, want)
			}
			if remaining < 1 || remaining > 30 {
				t.Fatalf("remaining = %d", remaining)
			}
		}
	}
	// Remaining seconds at t=59 is 1.
	if _, rem, err := TOTPAt(testTOTPRaw, time.Unix(59, 0)); err != nil || rem != 1 {
		t.Fatalf("remaining at 59 = %d err=%v", rem, err)
	}
}

func TestTOTPParsingVariants(t *testing.T) {
	at := time.Unix(59, 0).UTC()
	// Default 6 digits, SHA1, from the RFC vector mod 10^6.
	if code, _, err := TOTPAt(testTOTPRaw, at); err != nil || code != "287082" {
		t.Fatalf("raw default = %q err=%v", code, err)
	}
	// Lowercase, spaces and dashes tolerated; padding optional.
	messy := "gezd gnbv-gy3t qojq-gezdgnbv gy3tqojq"
	if code, _, err := TOTPAt(messy, at); err != nil || code != "287082" {
		t.Fatalf("messy raw = %q err=%v", code, err)
	}
	noPad := strings.TrimSuffix(testTOTPSHA256, "====")
	uri := "otpauth://totp/Issuer:alice?secret=" + noPad + "&algorithm=SHA256"
	if code, _, err := TOTPAt(uri, at); err != nil || code != "119246" { // 46119246 mod 10^6
		t.Fatalf("otpauth default digits = %q err=%v", code, err)
	}
	// Custom period honored via remaining counter.
	uri60 := "otpauth://totp/x?secret=" + testTOTPRaw + "&period=60&digits=8"
	if _, rem, err := TOTPAt(uri60, at); err != nil || rem != 1 {
		t.Fatalf("period=60 at 59 remaining = %d err=%v", rem, err)
	}
	for _, bad := range []string{
		"", "   ", "not!base32!", "otpauth://totp/x",
		"otpauth://hotp/x?secret=" + testTOTPRaw,
		"otpauth://totp/x?secret=" + testTOTPRaw + "&algorithm=MD5",
		"otpauth://totp/x?secret=" + testTOTPRaw + "&digits=abc",
		"otpauth://totp/x?secret=" + testTOTPRaw + "&digits=5",
		"otpauth://totp/x?secret=" + testTOTPRaw + "&digits=4",
		"otpauth://totp/x?secret=" + testTOTPRaw + "&digits=11",
		"otpauth://totp/x?secret=" + testTOTPRaw + "&digits=%zz",
		"otpauth://totp/x?secret=" + testTOTPRaw + "&period=0",
	} {
		if err := ValidateTOTPSecret(bad); err == nil {
			t.Fatalf("ValidateTOTPSecret(%q) accepted", bad)
		}
		if _, _, err := TOTPAt(bad, at); err == nil {
			t.Fatalf("TOTPAt(%q) accepted", bad)
		}
	}
	// Errors must never echo the secret.
	if _, _, err := TOTPAt("otpauth://totp/x?secret=SUPERSECRETVALUE&algorithm=MD5", at); err != nil && strings.Contains(err.Error(), "SUPERSECRETVALUE") {
		t.Fatalf("error leaked secret: %v", err)
	}
	code, rem, err := CurrentTOTP(testTOTPRaw)
	if err != nil || len(code) != 6 || rem < 1 || rem > 30 {
		t.Fatalf("CurrentTOTP = %q rem=%d err=%v", code, rem, err)
	}
}

func TestRedactValuesUnpaddedBase32AndBasicAuth(t *testing.T) {
	v, _ := loginTestVault(t)
	if _, err := v.AddLogin(&Login{
		Handle: "bob1", Name: "BobService", Username: "bob", Password: "password",
		TOTPSecret: testTOTPSHA256, // carries ==== padding
	}); err != nil {
		t.Fatal(err)
	}
	vals := v.RedactValues()
	if vals["bob1.basicAuth"] != "bob:password" {
		t.Fatalf("basicAuth pair = %q, want bob:password (vals=%v)", vals["bob1.basicAuth"], vals)
	}
	unpadded := strings.TrimRight(testTOTPSHA256, "=")
	found := false
	for _, val := range vals {
		if val == unpadded {
			found = true
		}
	}
	if !found {
		t.Fatalf("unpadded Base32 %q missing from RedactValues: %v", unpadded, vals)
	}
	if vals["bob1.totpSecretKey"] != strings.TrimRight(unpadded, "=") && vals["bob1.totpSecretKey"] == "" {
		t.Fatal("padded Base32 key missing")
	}
}

func TestValidateLoginFieldKeyErrorDoesNotEchoSecret(t *testing.T) {
	v, _ := loginTestVault(t)
	for i, badKey := range []string{"=mySecret123", "PIN:mySecret123", "bad=key:mySecret123"} {
		_, err := v.AddLogin(&Login{
			Handle: "bad" + string(rune('a'+i)), Name: "Bad",
			Fields: map[string]string{badKey: "value-123456"},
		})
		if err == nil {
			t.Fatalf("field key %q accepted", badKey)
		}
		if strings.Contains(err.Error(), "mySecret123") || strings.Contains(err.Error(), badKey) {
			t.Fatalf("error for field key %q echoed the secret: %v", badKey, err)
		}
	}
	if err := validateLogin(&Login{Name: "x", Fields: map[string]string{"PIN:mySecret123": "v123456"}}); err == nil || strings.Contains(err.Error(), "mySecret123") {
		t.Fatalf("validateLogin leaked or accepted: %v", err)
	}
}

func TestOpenDropsNilLogins(t *testing.T) {
	p := testPaths(t)
	if _, err := Init(p, ModeFile, nil); err != nil {
		t.Fatal(err)
	}
	v0, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"version":1,"secrets":{},"projects":{},"logins":{"ghost":null,"real":{"handle":"real","name":"Real","origins":[],"created":"2024-01-01T00:00:00Z","updated":"2024-01-01T00:00:00Z"}}}`)
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, v0.id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.Vault, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := v.f.Logins["ghost"]; ok {
		t.Fatal("nil login entry kept on Open")
	}
	if _, ok := v.GetLogin("real"); !ok {
		t.Fatal("real login dropped on Open")
	}
}
