package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

func TestValidateDomainAcceptsOnlyValidNames(t *testing.T) {
	tests := []struct {
		name   string
		domain string
		want   bool
	}{
		{name: "simple", domain: "example.com", want: true},
		{name: "subdomain", domain: "www.example.com.tr", want: true},
		{name: "punycode", domain: "xn--rnek-4qa.com", want: true},
		{name: "empty", domain: "", want: false},
		{name: "no dot", domain: "localhost", want: false},
		{name: "leading hyphen", domain: "-example.com", want: false},
		{name: "trailing hyphen", domain: "example-.com", want: false},
		{name: "short tld", domain: "example.c", want: false},
		{name: "numeric tld", domain: "example.123", want: false},
		{name: "underscore", domain: "bad_domain.com", want: false},
		{name: "empty label", domain: "example..com", want: false},
		{name: "too long label", domain: strings.Repeat("a", 64) + ".com", want: false},
		{name: "turkish chars", domain: "çalışma.com", want: false},
		{name: "german umlaut", domain: "münchen.de", want: false},
		{name: "too long domain", domain: strings.Repeat("abcdefghij.", 23) + "com", want: false},
		{name: "max length label", domain: strings.Repeat("a", 63) + ".com", want: true},
		{name: "punycode tld", domain: "example.xn--p1ai", want: true},
		{name: "uppercase", domain: "EXAMPLE.COM", want: true},
		{name: "space inside", domain: "exa mple.com", want: false},
		{name: "digit in tld", domain: "example.c0m", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateDomain(tt.domain); (err == nil) != tt.want {
				t.Fatalf("validateDomain(%q) = %v, want valid %v", tt.domain, err, tt.want)
			}
		})
	}
}

// The punycode forms are the ones that browsers send for these names.
func TestRunAcceptsPastedAddresses(t *testing.T) {
	tests := []struct {
		input string
		want  string // queried domain, empty when the input must be refused
	}{
		{"https://example.com/", "example.com"},
		{"http://www.example.com:8080/a/b?q=1#top", "www.example.com"},
		{"example.com/path", "example.com"},
		{"  example.com  ", "example.com"},
		{"https://user:secret@example.com/", "example.com"},
		{"türkçe.com", "xn--trke-2oa7j.com"},
		{"https://TÜRKÇE.com/sayfa", "xn--trke-2oa7j.com"},
		{"münchen.de", "xn--mnchen-3ya.de"},
		{"r3---sn.example.com", "r3---sn.example.com"},
		// Nothing behind the host matters
		{"https://example.com/100%-indirim", "example.com"},
		{"https://example.com#50%", "example.com"},
		{"example.com/a%", "example.com"},
		{"example.com/?u=https://example.org/", "example.com"},
		{"user@example.com", ""},
		{"https://", ""},
		{"https:///path", ""},
		{"http://[::1]/", ""},
		{"exa mple.com", ""},
		{"example.com&domain_name=example.org", ""},
		{"exa\u200bmple..com", ""},
		{"http://%zz/", ""},
		// Windows-1254, the ANSI encoding of a Turkish Windows
		{"t\xfcrk\xe7e.example.com", ""},
		{"https://\xfdstanbul.example.com/", ""},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			isolate(t)
			site := newFakeSite()
			useFakeSite(t, site)
			wantCode := ExitSuccess
			if tt.want == "" {
				wantCode = ExitInvalidArgs
			}
			code, stdout, stderr := runCLI(t, "--json", tt.input)
			if got := strings.Join(site.queries, ","); code != wantCode || got != tt.want {
				t.Fatalf("exit code = %d, queried %q; want %d and %q", code, got, wantCode, tt.want)
			}
			if strings.Contains(stdout+stderr, "secret") {
				t.Fatalf("output holds the password of the address: %s%s", stdout, stderr)
			}
		})
	}
}

func TestRunQueriesAddressAndDomainOnce(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	useFakeSite(t, site)
	writeFile(t, "sites.txt", "https://example.com/\nEXAMPLE.com\ntürkçe.com\nxn--trke-2oa7j.com\n")
	runCLI(t, "--json", "--liste", "sites.txt")
	if got := strings.Join(site.queries, ","); got != "example.com,xn--trke-2oa7j.com" {
		t.Fatalf("queries = %q, want each domain once", got)
	}
}

func TestTUIAcceptsPastedAddress(t *testing.T) {
	isolate(t)
	m := newTestModel()
	m.textInput.SetValue("https://türkçe.com/")
	m, _ = press(t, m, keyMsg(tea.KeyEnter))
	if m.state != stateQuerying || m.currentQuery != "xn--trke-2oa7j.com" {
		t.Fatalf("state = %v, query = %q; want the punycode domain queried", m.state, m.currentQuery)
	}
}

func TestParseArgs(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want CLIArgs
	}{
		{
			name: "domains and json",
			args: []string{"gih-sorgu", "--json", "example.com", "google.com"},
			want: CLIArgs{Domains: []string{"example.com", "google.com"}, JSONOutput: true},
		},
		{
			name: "list file",
			args: []string{"gih-sorgu", "--liste", "sites.txt"},
			want: CLIArgs{ListFile: "sites.txt"},
		},
		{
			name: "missing list file",
			args: []string{"gih-sorgu", "--liste"},
			want: CLIArgs{Error: "--liste seçeneği bir dosya adı gerektirir"},
		},
		{
			name: "help",
			args: []string{"gih-sorgu", "--help"},
			want: CLIArgs{ShowHelp: true},
		},
		{
			name: "version",
			args: []string{"gih-sorgu", "-v"},
			want: CLIArgs{ShowVersion: true},
		},
	}

	originalArgs := os.Args
	t.Cleanup(func() {
		os.Args = originalArgs
	})

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			os.Args = tt.args
			got := parseArgs()

			if strings.Join(got.Domains, ",") != strings.Join(tt.want.Domains, ",") {
				t.Fatalf("Domains = %#v, want %#v", got.Domains, tt.want.Domains)
			}
			if got.ListFile != tt.want.ListFile {
				t.Fatalf("ListFile = %q, want %q", got.ListFile, tt.want.ListFile)
			}
			if got.JSONOutput != tt.want.JSONOutput {
				t.Fatalf("JSONOutput = %v, want %v", got.JSONOutput, tt.want.JSONOutput)
			}
			if got.ShowHelp != tt.want.ShowHelp {
				t.Fatalf("ShowHelp = %v, want %v", got.ShowHelp, tt.want.ShowHelp)
			}
			if got.ShowVersion != tt.want.ShowVersion {
				t.Fatalf("ShowVersion = %v, want %v", got.ShowVersion, tt.want.ShowVersion)
			}
			if got.Error != tt.want.Error {
				t.Fatalf("Error = %q, want %q", got.Error, tt.want.Error)
			}
		})
	}
}

func TestLoadEnvFileAt(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	content := strings.Join([]string{
		"# ignored",
		"GEMINI_API_KEY=from-file",
		"USER_AGENT=\"quoted value\"",
		"GEMINI_MODEL=from-file",
		"export RATE_LIMIT_DELAY=250",
		"malformed",
		"",
	}, "\n")

	if err := os.WriteFile(envPath, []byte(content), 0600); err != nil {
		t.Fatalf("write env file: %v", err)
	}

	t.Setenv("GEMINI_API_KEY", "")
	t.Setenv("USER_AGENT", "")
	t.Setenv("GEMINI_MODEL", "from-system")
	t.Setenv("RATE_LIMIT_DELAY", "")

	if err := loadEnvFileAt(envPath); err != nil {
		t.Fatalf("loadEnvFileAt returned error: %v", err)
	}

	if got := os.Getenv("GEMINI_API_KEY"); got != "from-file" {
		t.Fatalf("GEMINI_API_KEY = %q, want from-file", got)
	}
	if got := os.Getenv("USER_AGENT"); got != "quoted value" {
		t.Fatalf("USER_AGENT = %q, want quoted value", got)
	}
	if got := os.Getenv("GEMINI_MODEL"); got != "from-system" {
		t.Fatalf("GEMINI_MODEL = %q, want from-system", got)
	}
	if got := os.Getenv("RATE_LIMIT_DELAY"); got != "250" {
		t.Fatalf("RATE_LIMIT_DELAY = %q, want 250", got)
	}
}

// The .env file of a directory from somebody else must not reach the loader of
// a child process or the certificates that protect the API key.
func TestEnvFileSetsOnlyDocumentedVariables(t *testing.T) {
	tests := map[string]bool{
		"GEMINI_API_KEY":        true,
		"GEMINI_MODEL":          true,
		"GEMINI_MAX_TOKENS":     true,
		"USER_AGENT":            true,
		"RATE_LIMIT_DELAY":      true,
		"HTTPS_PROXY":           true,
		"HTTP_PROXY":            true,
		"NO_PROXY":              true,
		"https_proxy":           true,
		"http_proxy":            true,
		"no_proxy":              true,
		"LD_PRELOAD":            false,
		"DYLD_INSERT_LIBRARIES": false,
		"SSL_CERT_FILE":         false,
		"SSL_CERT_DIR":          false,
		"REQUEST_METHOD":        false,
		"GEMINI_API_KEY_OLD":    false,
	}
	for name, allowed := range tests {
		t.Run(name, func(t *testing.T) {
			isolate(t)
			t.Setenv(name, "")
			writeFile(t, ".env", name+"=from-file\n")
			_, stderr := captureOutput(t, func() {
				if err := loadEnvFileAt(".env"); err != nil {
					t.Errorf("loadEnvFileAt: %v", err)
				}
			})
			want := ""
			if allowed {
				want = "from-file"
			}
			if got := os.Getenv(name); got != want {
				t.Errorf("%s = %q, want %q", name, got, want)
			}
			if warned := strings.Contains(stderr, name); warned == allowed || strings.Contains(stderr, "from-file") {
				t.Errorf("stderr = %q, want a warning only for a refused name and never the value", stderr)
			}
		})
	}
}

// Windows Notepad can save a text file with a UTF-8 byte order mark.
func TestFilesWithByteOrderMark(t *testing.T) {
	isolate(t)
	writeFile(t, ".env", "\ufeffGEMINI_API_KEY=from-file\r\n")
	writeFile(t, "comment.txt", "\ufeff# comment\r\nexample.com\r\n")
	writeFile(t, "sites.txt", "\ufeffexample.com\r\n\r\n# comment\r\n  example.org  \r\n")
	t.Setenv("GEMINI_API_KEY", "")

	captureOutput(t, func() {
		if err := loadEnvFileAt(".env"); err != nil {
			t.Errorf("loadEnvFileAt: %v", err)
		}
	})
	if got := os.Getenv("GEMINI_API_KEY"); got != "from-file" {
		t.Errorf("GEMINI_API_KEY = %q, want from-file", got)
	}
	for file, want := range map[string]string{"comment.txt": "example.com", "sites.txt": "example.com,example.org"} {
		domains, err := loadDomainsFromFile(file)
		if err != nil {
			t.Errorf("loadDomainsFromFile(%s): %v", file, err)
		}
		if got := strings.Join(domains, ","); got != want {
			t.Errorf("domains of %s = %q, want %q", file, got, want)
		}
	}
}

func TestIsCaptchaError(t *testing.T) {
	if !isCaptchaError(wrongCodeHTML) {
		t.Fatalf("expected the wrong code page to be detected")
	}
	pages := map[string]string{"query form": sessionHTML, "result": blockedHTML, "rejected token": badTokenHTML}
	for name, page := range pages {
		if isCaptchaError(page) {
			t.Fatalf("%s page detected as CAPTCHA error", name)
		}
	}
}

func TestClamp(t *testing.T) {
	tests := []struct {
		name  string
		value int
		min   int
		max   int
		want  int
	}{
		{"within range", 5, 0, 10, 5},
		{"below min", -5, 0, 10, 0},
		{"above max", 15, 0, 10, 10},
		{"at min", 0, 0, 10, 0},
		{"at max", 10, 0, 10, 10},
		{"negative range", -5, -10, 0, -5},
		{"all equal", 5, 5, 5, 5},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := clamp(tt.value, tt.min, tt.max); got != tt.want {
				t.Fatalf("clamp(%d, %d, %d) = %d, want %d", tt.value, tt.min, tt.max, got, tt.want)
			}
		})
	}
}

func TestFormatDuration(t *testing.T) {
	tests := []struct {
		d    time.Duration
		want string
	}{
		{100 * time.Millisecond, "100ms"},
		{1 * time.Second, "1.00s"},
		{1500 * time.Millisecond, "1.50s"},
		{5 * time.Second, "5.00s"},
		{1 * time.Minute, "1m 0.0s"},
		{90 * time.Second, "1m 30.0s"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := formatDuration(tt.d); got != tt.want {
				t.Fatalf("formatDuration(%v) = %q, want %q", tt.d, got, tt.want)
			}
		})
	}
}

func TestProfilDurum(t *testing.T) {
	tests := []struct {
		status string
		want   string
	}{
		{"erisim", "Erişilebilir"},
		{"engelli", "Engelli"},
		{"bilinmiyor", "Erişilebilir"},
		{"", "Erişilebilir"},
		{"unknown", "Erişilebilir"},
	}

	for _, tt := range tests {
		t.Run(tt.status, func(t *testing.T) {
			if got := profilDurum(tt.status); got != tt.want {
				t.Fatalf("profilDurum(%q) = %q, want %q", tt.status, got, tt.want)
			}
		})
	}
}

func TestFormatTimeAgo(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name string
		t    time.Time
		want string
	}{
		{"zero", time.Time{}, "?"},
		{"now", now, "şimdi"},
		{"minutes", now.Add(-5 * time.Minute), "5 dk önce"},
		{"hours", now.Add(-2 * time.Hour), "2 sa önce"},
		{"days", now.Add(-3 * 24 * time.Hour), "3 gün önce"},
		{"months", now.Add(-60 * 24 * time.Hour), "2 ay önce"},
		{"years", now.Add(-2 * 365 * 24 * time.Hour), "2 yıl önce"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := formatTimeAgo(tt.t); got != tt.want {
				t.Fatalf("formatTimeAgo(%v) = %q, want %q", tt.t, got, tt.want)
			}
		})
	}
}

func TestParseCookies(t *testing.T) {
	cookies := []*http.Cookie{
		{Name: "session", Value: "abc123"},
		{Name: "user", Value: "john"},
		{Name: "token", Value: "xyz"},
	}

	got := parseCookies(cookies)
	if got["session"] == nil || got["session"].Value != "abc123" {
		t.Fatalf("session = %v, want abc123", got["session"])
	}
	if got["user"] == nil || got["user"].Value != "john" {
		t.Fatalf("user = %v, want john", got["user"])
	}
	if got["token"] == nil || got["token"].Value != "xyz" {
		t.Fatalf("token = %v, want xyz", got["token"])
	}
}

func TestCookiesToString(t *testing.T) {
	cookies := map[string]*http.Cookie{
		"session": {Name: "session", Value: "abc123"},
		"user":    {Name: "user", Value: "john"},
	}

	got := cookiesToString(cookies)
	if !strings.Contains(got, "session=abc123") {
		t.Fatalf("missing session cookie in %q", got)
	}
	if !strings.Contains(got, "user=john") {
		t.Fatalf("missing user cookie in %q", got)
	}
}

func TestMergeCookies(t *testing.T) {
	existing := map[string]*http.Cookie{
		"session": {Name: "session", Value: "old"},
		"legacy":  {Name: "legacy", Value: "keep"},
		"deleted": {Name: "deleted", Value: "old"},
		"expired": {Name: "expired", Value: "old"},
		"past":    {Name: "past", Value: "old"},
	}
	incoming := []*http.Cookie{
		{Name: "session", Value: "new"},
		{Name: "deleted", Value: "", MaxAge: 0},
		{Name: "expired", Value: "x", MaxAge: -1},
		{Name: "past", Value: "x", Expires: time.Now().Add(-time.Hour)},
	}

	got := mergeCookies(existing, parseCookies(incoming))
	if got["session"] == nil || got["session"].Value != "new" {
		t.Fatalf("session not updated: %v", got["session"])
	}
	if got["legacy"] == nil || got["legacy"].Value != "keep" {
		t.Fatalf("legacy cookie missing: %v", got["legacy"])
	}
	for _, name := range []string{"deleted", "expired", "past"} {
		if got[name] != nil {
			t.Errorf("cookie %q = %v, want it removed", name, got[name])
		}
	}
}

func TestBatchProgress(t *testing.T) {
	dir := t.TempDir()
	progressFile := filepath.Join(dir, "progress.json")

	bp := &BatchProgress{
		Domains: []string{"example.com", "test.com"},
		Results: []*QueryResult{
			{Domain: "example.com", EngelliMi: false, Parsed: true, AileProfili: "erisim", CocukProfili: "erisim"},
			{Domain: "test.com", EngelliMi: true, Parsed: true, AileProfili: "engelli", CocukProfili: "engelli"},
		},
	}

	if err := saveBatchProgress(progressFile, bp); err != nil {
		t.Fatalf("saveBatchProgress error: %v", err)
	}

	loaded, err := loadBatchProgress(progressFile)
	if err != nil {
		t.Fatalf("loadBatchProgress error: %v", err)
	}

	if len(loaded.Domains) != 2 || loaded.Domains[0] != "example.com" {
		t.Fatalf("domains mismatch: %v", loaded.Domains)
	}
	if len(loaded.Results) != 2 || loaded.Results[0].Domain != "example.com" {
		t.Fatalf("results mismatch: %v", loaded.Results)
	}

	if progressFileName("sites.txt") != "sites.txt.progress.json" {
		t.Fatalf("unexpected progress file name: %s", progressFileName("sites.txt"))
	}
	if progressFileName("") != "gih-sorgu-progress.json" {
		t.Fatalf("unexpected default progress file name: %s", progressFileName(""))
	}
}

func TestDecompressResponse(t *testing.T) {
	t.Run("gzip", func(t *testing.T) {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if _, err := gz.Write([]byte("test data")); err != nil {
			t.Fatalf("gzip write: %v", err)
		}
		if err := gz.Close(); err != nil {
			t.Fatalf("gzip close: %v", err)
		}

		body := io.NopCloser(&buf)
		got, err := decompressResponse(body, "gzip")
		if err != nil {
			t.Fatalf("decompressResponse error: %v", err)
		}
		if string(got) != "test data" {
			t.Fatalf("got %q, want test data", string(got))
		}
	})

	t.Run("identity", func(t *testing.T) {
		body := io.NopCloser(bytes.NewReader([]byte("test data")))
		got, err := decompressResponse(body, "")
		if err != nil {
			t.Fatalf("decompressResponse error: %v", err)
		}
		if string(got) != "test data" {
			t.Fatalf("got %q, want test data", string(got))
		}
	})
}

// RFC 9110 defines "deflate" as the zlib format, but some servers send raw
// deflate data.
func TestDecompressResponseReadsBothDeflateFormats(t *testing.T) {
	writers := map[string]func(io.Writer) (io.WriteCloser, error){
		"zlib": func(w io.Writer) (io.WriteCloser, error) { return zlib.NewWriter(w), nil },
		"raw":  func(w io.Writer) (io.WriteCloser, error) { return flate.NewWriter(w, flate.BestSpeed) },
	}
	for name, newWriter := range writers {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			w, err := newWriter(&buf)
			if err != nil {
				t.Fatalf("new writer: %v", err)
			}
			if _, err := io.WriteString(w, blockedHTML); err != nil {
				t.Fatalf("compress: %v", err)
			}
			if err := w.Close(); err != nil {
				t.Fatalf("close writer: %v", err)
			}
			got, err := decompressResponse(&buf, "deflate")
			if err != nil || string(got) != blockedHTML {
				t.Fatalf("decompressResponse = %d bytes, error %v; want the original %d bytes", len(got), err, len(blockedHTML))
			}
		})
	}

	for name, body := range map[string]string{"empty": "", "one byte": "x", "garbage": "not compressed"} {
		if got, err := decompressResponse(strings.NewReader(body), "deflate"); err == nil {
			t.Errorf("%s body = %q without an error", name, got)
		}
	}
}

// setProxyEnv replaces the proxy settings of the machine for this test. The
// lower-case names come first, because Windows treats both as one variable.
func setProxyEnv(t *testing.T, httpsProxy, noProxy string) {
	t.Helper()
	for _, name := range []string{"http_proxy", "https_proxy", "no_proxy", "HTTP_PROXY"} {
		t.Setenv(name, "")
	}
	t.Setenv("HTTPS_PROXY", httpsProxy)
	t.Setenv("NO_PROXY", noProxy)
}

// closedAddress returns an address of this machine that refuses connections.
func closedAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return listener.Addr().String()
}

// requestError sends a request that must fail and returns its error.
func requestError(t *testing.T, client *http.Client, address string) error {
	t.Helper()
	resp, err := client.Get(address)
	if err == nil {
		t.Fatalf("GET %s succeeded, want an error (%v)", address, resp.Body.Close())
	}
	return err
}

func TestRefusedConnectionNamesTheProxy(t *testing.T) {
	address := closedAddress(t)
	client := loopbackOnly(t, insecureClient)

	setProxyEnv(t, "http://"+address, "")
	if text := translateNetworkError(requestError(t, client, BaseURL)); !strings.Contains(text, "proxy") {
		t.Errorf("text for a stopped proxy = %q, want it to name the proxy", text)
	}
	// A request to this machine never goes through the proxy
	if text := translateNetworkError(requestError(t, client, "https://"+address)); !strings.Contains(text, "sunucu bağlantıyı reddetti") {
		t.Errorf("text for a stopped server = %q, want it to name the server", text)
	}
}

// The numbers are the Windows socket errors, whose text comes from the system
// in its own language.
func TestTranslateNetworkErrorKnowsEverySystem(t *testing.T) {
	tests := map[string][]error{
		"sunucu bağlantıyı reddetti": {syscall.ECONNREFUSED, syscall.Errno(10061)},
		"bağlantı sıfırlandı":        {syscall.ECONNRESET, syscall.ECONNABORTED, syscall.EPIPE, syscall.Errno(10053), syscall.Errno(10054)},
		"ağa ulaşılamıyor":           {syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.ENETDOWN, syscall.Errno(10050), syscall.Errno(10051), syscall.Errno(10065)},
		"bağlantıyı erken kapattı":   {io.EOF, io.ErrUnexpectedEOF},
		"sunucuya ulaşılamıyor":      {&net.DNSError{Err: "no such host", Name: "www.example.com", IsNotFound: true}},
	}
	for want, causes := range tests {
		for _, cause := range causes {
			err := &url.Error{Op: "Get", URL: "https://www.example.com", Err: &net.OpError{Op: "dial", Net: "tcp", Err: cause}}
			text := translateNetworkError(err)
			if !strings.Contains(text, want) || strings.Contains(text, "dial") {
				t.Errorf("text for %#v = %q, want %q", cause, text, want)
			}
		}
	}
}

// loopbackOnly returns a copy of client that can only connect to this machine.
func loopbackOnly(t *testing.T, client *http.Client) *http.Client {
	t.Helper()
	original, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is %T, want *http.Transport", client.Transport)
	}
	transport := original.Clone()
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !strings.HasPrefix(addr, "127.0.0.1:") {
			return nil, fmt.Errorf("direct connection to %s", addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

// newTunnelProxy returns a CONNECT proxy handler that sends every tunnel to
// target and records the hosts that clients asked for.
func newTunnelProxy(target string, hosts chan<- string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hosts <- r.Method + " " + r.Host
		upstream, err := net.Dial("tcp", target)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		client, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if _, err := io.WriteString(client, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
			return
		}
		go pipeConn(upstream, client)
		go pipeConn(client, upstream)
	})
}

// pipeConn copies until one side closes, then closes both. The end of a tunnel
// is no test result, so its errors only end the copy.
func pipeConn(dst, src net.Conn) {
	defer func() {
		if errors.Join(dst.Close(), src.Close()) != nil {
			return
		}
	}()
	if _, err := io.Copy(dst, src); err != nil {
		return
	}
}

func get(t *testing.T, client *http.Client, address string) (string, error) {
	t.Helper()
	resp, err := client.Get(address)
	if err != nil {
		return "", err
	}
	body, err := io.ReadAll(resp.Body)
	return string(body), errors.Join(err, resp.Body.Close())
}

func TestClientsUseProxyFromEnvironment(t *testing.T) {
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, "through the proxy"); err != nil {
			t.Errorf("write: %v", err)
		}
	}))
	defer site.Close()
	site.Config.ErrorLog = stdlog.New(io.Discard, "", 0)
	hosts := make(chan string, 4)
	proxy := httptest.NewServer(newTunnelProxy(site.Listener.Addr().String(), hosts))
	defer proxy.Close()
	setProxyEnv(t, proxy.URL, "")

	body, err := get(t, loopbackOnly(t, insecureClient), BaseURL+QueryPath)
	if err != nil || body != "through the proxy" {
		t.Fatalf("GİH request: body %q, error %v; want the answer through the proxy", body, err)
	}
	if host := <-hosts; host != "CONNECT www.guvenlinet.org.tr:443" {
		t.Errorf("proxy got %q, want a tunnel to the GİH site", host)
	}

	// The proxy cannot read the API key, because Gemini keeps the certificate
	// check inside the tunnel.
	_, err = get(t, loopbackOnly(t, secureClient), "https://generativelanguage.googleapis.com/")
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); !ok {
		t.Fatalf("Gemini request error = %v, want a certificate error", err)
	}
	if host := <-hosts; host != "CONNECT generativelanguage.googleapis.com:443" {
		t.Errorf("proxy got %q, want a tunnel to Gemini", host)
	}
}

// The client without a certificate check must not talk TLS to any other host,
// and an https:// proxy is another host.
func TestInsecureClientRefusesHTTPSProxy(t *testing.T) {
	hosts := make(chan string, 1)
	proxy := httptest.NewTLSServer(newTunnelProxy("127.0.0.1:0", hosts))
	defer proxy.Close()
	setProxyEnv(t, strings.Replace(proxy.URL, "https://", "https://user:secret@", 1), "")

	_, err := get(t, loopbackOnly(t, insecureClient), BaseURL+QueryPath)
	if err == nil || !strings.Contains(err.Error(), "https:// proxy") {
		t.Errorf("error = %v, want a refused https:// proxy", err)
	}
	if err != nil && strings.Contains(err.Error(), "secret") {
		t.Errorf("error holds the proxy password: %v", err)
	}
	if len(hosts) != 0 {
		t.Errorf("proxy got %q, want no request", <-hosts)
	}
}

func TestClientsHonorNoProxy(t *testing.T) {
	setProxyEnv(t, "http://127.0.0.1:1", ".guvenlinet.org.tr")
	_, err := get(t, loopbackOnly(t, insecureClient), BaseURL+QueryPath)
	if err == nil || !strings.Contains(err.Error(), "direct connection to www.guvenlinet.org.tr:443") {
		t.Fatalf("error = %v, want a direct connection", err)
	}
}

// A proxy address that cannot be used must stop the program, because a direct
// request would show the address of the machine that the user wanted to hide.
func TestRunRefusesInvalidProxyAddress(t *testing.T) {
	tests := []struct {
		name, proxy string
		valid       bool
	}{
		{"percent sign in the password", "http://user:secret%zz@proxy.example.com:8080", false},
		{"hash in the password", "http://user:secret#x@proxy.example.com:8080", false},
		{"hash after a digit password", "http://user:12#secret@proxy.example.com:8080", false},
		{"slash in the password", "http://user:12/secret@proxy.example.com:8080", false},
		{"letters in the port", "http://proxy.example.com:80a", false},
		{"no host", "http://", false},
		{"unknown scheme", "ftp://proxy.example.com:8080", false},
		{"misspelled scheme", "http:/proxy.example.com:8080", false},
		{"http", "http://proxy.example.com:8080", true},
		{"http with a slash", "http://proxy.example.com:8080/", true},
		{"escaped password", "http://user:pa%25ss%23@proxy.example.com:8080", true},
		{"socks5", "socks5://127.0.0.1:1080", true},
		{"no scheme", "proxy.example.com:8080", true},
		{"IP without a scheme", "127.0.0.1:8080", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolate(t)
			site := newFakeSite()
			useFakeSite(t, site)
			setProxyEnv(t, tt.proxy, "")
			code, stdout, stderr := runCLI(t, "--json", "example.com")
			if tt.valid {
				if code != ExitSuccess {
					t.Fatalf("exit code = %d, want %d for a valid address:\n%s", code, ExitSuccess, stdout)
				}
				return
			}
			if code != ExitConfigError || site.sessionCalls != 0 {
				t.Errorf("exit code = %d, site requests = %d; want %d before any request", code, site.sessionCalls, ExitConfigError)
			}
			assertJSONErrors(t, stdout, ErrorCodeConfigError)
			if !strings.Contains(stdout, "HTTPS_PROXY") || strings.Contains(stdout+stderr, "secret") {
				t.Errorf("output = %s%s, want the name of the variable without its value", stdout, stderr)
			}
			_, stdout, stderr = runCLI(t, "example.com")
			if !strings.Contains(stderr, "HTTPS_PROXY") || strings.Contains(stdout, "aistudio.google.com") {
				t.Errorf("text output = %s%s, want the proxy error without the API key help", stdout, stderr)
			}
		})
	}
}

// redirectChain answers each request with a redirect to the next address and
// records the headers that each address got.
type redirectChain struct {
	next    map[string]string
	headers map[string]http.Header
}

func (c *redirectChain) RoundTrip(req *http.Request) (*http.Response, error) {
	address := req.URL.String()
	c.headers[address] = req.Header.Clone()
	if next := c.next[address]; next != "" {
		return fakeResponse(req, http.StatusFound, http.Header{"Location": {next}}, ""), nil
	}
	return fakeResponse(req, http.StatusOK, nil, "end"), nil
}

// follow sends a request with secrets through client and returns the headers
// that each address of the chain got.
func follow(t *testing.T, client *http.Client, addresses ...string) (map[string]http.Header, error) {
	t.Helper()
	chain := &redirectChain{next: map[string]string{}, headers: map[string]http.Header{}}
	for i := 1; i < len(addresses); i++ {
		chain.next[addresses[i-1]] = addresses[i]
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, addresses[0], nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("x-goog-api-key", "secret-key")
	req.Header.Set("Cookie", "PHPSESSID=secret")
	resp, err := (&http.Client{Transport: chain, CheckRedirect: client.CheckRedirect}).Do(req)
	if err != nil {
		return chain.headers, err
	}
	return chain.headers, resp.Body.Close()
}

func TestRedirectsKeepAPIKeyOnItsHost(t *testing.T) {
	const start, same = "https://a.example.com/1", "https://a.example.com/2"
	const other, otherAgain = "https://b.example.org/1", "https://b.example.org/2"
	got, err := follow(t, secureClient, start, same, other, otherAgain)
	if err != nil {
		t.Fatalf("follow: %v", err)
	}
	if got[same].Get("x-goog-api-key") == "" {
		t.Error("the API key is missing on the same host")
	}
	for _, address := range []string{other, otherAgain} {
		if value := got[address].Get("x-goog-api-key"); value != "" {
			t.Errorf("%s got the API key %q, want no secret on another host", address, value)
		}
	}
}

// The client without a certificate check cannot trust the address of a
// redirect, so it must not reach any other service with it.
func TestInsecureClientStaysOnTheSite(t *testing.T) {
	const start = "https://www.guvenlinet.org.tr/sorgula"
	tests := []struct {
		target  string
		allowed bool
	}{
		{"https://www.guvenlinet.org.tr/yeni", true},
		{"https://www.guvenlinet.org.tr:443/yeni", true},
		{"https://guvenlinet.org.tr/sorgula", true},
		{"http://www.guvenlinet.org.tr/sorgula", false},
		{"https://www.guvenlinet.org.tr:8443/sorgula", false},
		{"http://127.0.0.1:8080/admin/reboot?x=1", false},
		{"https://127.0.0.1/", false},
		{"https://192.168.1.1/", false},
		{"https://example.com/", false},
		{"https://www.guvenlinet.org.tr.example.com/", false},
		{"https://www.guvenlinet.org.tr@example.com/", false},
	}
	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			got, err := follow(t, insecureClient, start, tt.target)
			headers, reached := got[tt.target]
			if reached != tt.allowed || (err == nil) != tt.allowed {
				t.Fatalf("request sent = %v, error = %v; want a request only for the site", reached, err)
			}
			if tt.allowed && strings.Contains(tt.target, "/yeni") && headers.Get("Cookie") == "" {
				t.Error("the session cookie is missing on the same host")
			}
		})
	}
}

func TestRedirectToPlainHTTPDropsAPIKey(t *testing.T) {
	const plain = "http://a.example.com/1"
	got, err := follow(t, secureClient, "https://a.example.com/1", plain)
	if err != nil {
		t.Fatalf("follow: %v", err)
	}
	if value := got[plain].Get("x-goog-api-key"); value != "" {
		t.Fatalf("API key = %q over plain HTTP, want none", value)
	}
}

func TestRedirectLoopEnds(t *testing.T) {
	const address = "https://www.guvenlinet.org.tr/sorgula"
	for name, client := range map[string]*http.Client{"secure": secureClient, "insecure": insecureClient} {
		if _, err := follow(t, client, address, address); err == nil || !strings.Contains(err.Error(), "çok fazla yönlendirme") {
			t.Errorf("%s client error = %v, want the end of an endless redirect", name, err)
		}
	}
}

func TestOutputJSONError(t *testing.T) {
	domain := "example.com"
	out, _ := captureOutput(t, func() {
		outputJSONError(JSONErrorOutput{Domain: &domain, Error: "test error", ErrorCode: ErrorCodeNetworkError})
	})

	var got JSONErrorOutput
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("unmarshal output: %v", err)
	}

	if got.Status != false {
		t.Fatalf("Status = %v, want false", got.Status)
	}
	if got.Error != "test error" {
		t.Fatalf("Error = %q, want %q", got.Error, "test error")
	}
	if got.ErrorCode != ErrorCodeNetworkError {
		t.Fatalf("ErrorCode = %q, want %q", got.ErrorCode, ErrorCodeNetworkError)
	}
	if got.Domain == nil || *got.Domain != domain {
		t.Fatalf("Domain = %#v, want %q", got.Domain, domain)
	}
}

func TestClassifyError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, ""},
		{"captcha rejected", errors.New("CAPTCHA kodu hatalı"), ErrorCodeCaptchaSolveError},
		{"captcha download timeout", errors.New("CAPTCHA indirme başarısız: istek zaman aşımına uğradı, daha sonra tekrar deneyin"), ErrorCodeNetworkError},
		{"query refused", errors.New("sorgu başarısız: sunucu bağlantıyı reddetti, daha sonra tekrar deneyin"), ErrorCodeNetworkError},
		{"waf blocked", errors.New("CAPTCHA isteği WAF tarafından engellendi - cookie sorunu"), ErrorCodeNetworkError},
		{"general", errors.New("something else"), ErrorCodeGeneralError},
		{"session request", errors.New("oturum isteği başarısız: bağlantı sıfırlandı"), ErrorCodeNetworkError},
		{"session status", errors.New("oturum başarısız: HTTP 500"), ErrorCodeNetworkError},
		{"bare timeout", errors.New("istek zaman aşımına uğradı"), ErrorCodeNetworkError},
		{"bare dns", errors.New("sunucuya ulaşılamıyor"), ErrorCodeNetworkError},
		{"not png", errors.New("geçersiz CAPTCHA yanıtı: PNG değil"), ErrorCodeNetworkError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyError(tt.err); got != tt.want {
				t.Fatalf("classifyError(%q) = %q, want %q", tt.err, got, tt.want)
			}
		})
	}
}

func TestParseHTML(t *testing.T) {
	tests := []struct {
		name     string
		html     string
		want     QueryResult
		wantDate string
		wantMsg  string
	}{
		{
			name:     "both profiles blocked",
			html:     blockedHTML,
			want:     QueryResult{AileProfili: "engelli", CocukProfili: "engelli", EngelliMi: true, Parsed: true},
			wantDate: "2024-10-20 22:34:15",
			wantMsg:  "Bu alan adı aile ve çocuk profilinde görüntülenememektedir. (2024-10-20 22:34:15)",
		},
		{
			name:    "both profiles accessible",
			html:    accessibleHTML,
			want:    QueryResult{AileProfili: "erisim", CocukProfili: "erisim", Parsed: true},
			wantMsg: "Bu alan adı çocuk ve aile profilinde görüntülenmektedir.",
		},
		{
			name:    "child profile blocked",
			html:    resultHTML("✔ Erişilebilir", "✖ Erişilemez", "info", "Bu alan adı aile profilinde tercihe göre (SOSYAL MEDYA) görüntülenmektedir."),
			want:    QueryResult{AileProfili: "erisim", CocukProfili: "engelli", EngelliMi: true, Parsed: true},
			wantMsg: "Bu alan adı aile profilinde tercihe göre (SOSYAL MEDYA) görüntülenmektedir.",
		},
		{
			name:    "domain not reviewed yet",
			html:    resultHTML("✔ Erişilebilir", "⚠ Erişilemez", "info", "Bu alan adı aile profilinde görüntülenmektedir. (Not: Alan adı henüz incelenmemiş olabilir.)"),
			want:    QueryResult{AileProfili: "erisim", CocukProfili: "engelli", EngelliMi: true, Parsed: true},
			wantMsg: "Bu alan adı aile profilinde görüntülenmektedir. (Not: Alan adı henüz incelenmemiş olabilir.)",
		},
		{name: "unknown page", html: unknownHTML},
		{name: "query form without a result", html: sessionHTML},
		{name: "unknown profile status", html: resultHTML("✔ Erişilebilir", "Bakımda", "info", "Bakım.")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseHTML(tt.html, "example.com")
			tt.want.Domain = "example.com"
			assertQueryResult(t, got, tt.want, tt.wantDate, tt.wantMsg)
		})
	}
}

// assertQueryResult compares a parsed result with the wanted fields; an empty
// wantDate or wantMsg means the pointer must be nil.
func assertQueryResult(t *testing.T, got *QueryResult, want QueryResult, wantDate, wantMsg string) {
	t.Helper()
	if got.Domain != want.Domain || got.AileProfili != want.AileProfili || got.CocukProfili != want.CocukProfili ||
		got.EngelliMi != want.EngelliMi || got.Parsed != want.Parsed {
		t.Fatalf("result = %+v, want %+v", *got, want)
	}
	if deref(got.EngelTarihi) != wantDate {
		t.Fatalf("EngelTarihi = %q, want %q", deref(got.EngelTarihi), wantDate)
	}
	if deref(got.Mesaj) != wantMsg {
		t.Fatalf("Mesaj = %q, want %q", deref(got.Mesaj), wantMsg)
	}
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func TestLoadEnvFileAtEdgeCases(t *testing.T) {
	t.Run("missing file is not an error", func(t *testing.T) {
		if err := loadEnvFileAt(filepath.Join(t.TempDir(), ".env")); err != nil {
			t.Fatalf("loadEnvFileAt on a missing file returned %v, want nil", err)
		}
	})

	t.Run("value the OS rejects is an error", func(t *testing.T) {
		envPath := filepath.Join(t.TempDir(), ".env")
		if err := os.WriteFile(envPath, []byte("USER_AGENT=bad\x00value\n"), 0600); err != nil {
			t.Fatalf("write env file: %v", err)
		}
		t.Setenv("USER_AGENT", "")
		if err := loadEnvFileAt(envPath); err == nil {
			t.Fatalf("loadEnvFileAt returned nil, want the os.Setenv error for a value with a NUL byte")
		}
	})

	t.Run("quotes, spaces and empty keys", func(t *testing.T) {
		envPath := filepath.Join(t.TempDir(), ".env")
		content := "USER_AGENT='single value'\n=orphan\n  GEMINI_MODEL  =  spaced  \nGEMINI_API_KEY=a=b\n"
		if err := os.WriteFile(envPath, []byte(content), 0600); err != nil {
			t.Fatalf("write env file: %v", err)
		}
		want := map[string]string{"USER_AGENT": "single value", "GEMINI_MODEL": "spaced", "GEMINI_API_KEY": "a=b"}
		for key := range want {
			t.Setenv(key, "")
		}
		if err := loadEnvFileAt(envPath); err != nil {
			t.Fatalf("loadEnvFileAt returned error: %v", err)
		}
		for key, value := range want {
			if got := os.Getenv(key); got != value {
				t.Fatalf("%s = %q, want %q", key, got, value)
			}
		}
	})
}

// ============================================================================
// FAKE GIH AND GEMINI SERVERS
// ============================================================================

const (
	unknownHTML    = `<html><body>beklenmeyen yanıt</body></html>`
	fakeCode       = "AB12cd"
	geminiOK       = `{"candidates":[{"content":{"parts":[{"text":"` + fakeCode + `"}]},"finishReason":"STOP"}]}`
	geminiAuthBody = `{"error":{"code":401,"message":"bad key","status":"UNAUTHENTICATED"}}`
	// geminiInvalidKeyBody has the form of the real answer to an invalid key.
	geminiInvalidKeyBody = `{"error":{"code":400,"message":"API key not valid.","status":"INVALID_ARGUMENT","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"API_KEY_INVALID","domain":"googleapis.com"}]}}`

	fakeToken = "5bc5fa58"
	fakePNG   = "\x89PNG\r\n\x1a\nfake"

	// Parts of the pages of guvenlinet.org.tr/sorgula
	formHTML = `<form method="post" action="/sorgula">
		<input type="hidden" name="csrf_token" value="` + fakeToken + `">
		<label for="security_code">Güvenlik Kodu: <span style="color:red;">*</span></label></form>`
	noteHTML = `<div class="alert alert-info" style="margin-top: 30px;">
		<h4 style="font-size: 15px;">ℹ️ Bilgilendirme</h4></div>`
	sessionHTML   = formHTML + noteHTML
	wrongCodeHTML = `<div class="alert alert-danger" role="alert"><ul style="margin:0;"><li>Güvenlik kodunu yanlış girdiniz veya kodun süresi doldu.</li></ul></div>` + sessionHTML
	badTokenHTML  = `<div class="alert alert-danger" role="alert"><ul style="margin:0;"><li>Oturum güvenliği doğrulaması başarısız oldu. Lütfen sayfayı yenileyiniz.</li></ul></div>` + sessionHTML
	badDomainHTML = `<div class="alert alert-danger" role="alert"><ul style="margin:0;"><li>Alan adını yanlış girdiniz. Lütfen kontrol ediniz.</li></ul></div>` + sessionHTML
)

var (
	accessibleHTML = resultHTML("✔ Erişilebilir", "✔ Erişilebilir", "success", "Bu alan adı çocuk ve aile profilinde görüntülenmektedir.")
	blockedHTML    = resultHTML("✖ Erişilemez", "✖ Erişilemez", "danger", "Bu alan adı aile ve çocuk profilinde görüntülenememektedir. (2024-10-20 22:34:15)")
)

// resultHTML builds a result page with the given profile cells and message.
func resultHTML(family, child, alert, message string) string {
	return fmt.Sprintf(`%s<div id="form-sonuc" style="margin-top: 20px;">
		<table><thead><tr><th>Aile Profili</th><th>Çocuk Profili</th></tr></thead>
		<tbody><tr><td>example.com</td>
		<td style="text-align:center;"><span style="font-weight:bold;">%s</span></td>
		<td style="text-align:center;"><span style="font-weight:bold;">%s</span></td></tr></tbody></table>
		<div class="alert alert-%s" style="margin-bottom:15px;">
			%s                </div></div>%s`, formHTML, family, child, alert, message, noteHTML)
}

// fakeSite stands in for guvenlinet.org.tr and the Gemini API. It records the
// requests it gets so tests can check retry and session behavior.
type fakeSite struct {
	mu            sync.Mutex
	sessionStatus int
	sessionBody   string
	captchaStatus int
	captchaBody   string
	geminiStatus  int
	geminiHeader  http.Header
	geminiBody    string
	geminiReadErr error
	closeErr      error                         // returned when a response body is closed
	dropBody      func(req *http.Request) error // error at the end of the body; nil sends it whole
	queryStatus   int
	queryType     string // content type of the query answer
	queryHTML     func(domain string, call int) string
	onQuery       func(ctx context.Context, domain string) error // runs before the answer

	sessionCalls   int
	geminiCalls    int
	queries        []string
	captchaCookies []string
	geminiAPIKey   string
	geminiPath     string
	geminiRequest  []byte   // body of the last Gemini request
	userAgents     []string // of every request to the site
}

func newFakeSite() *fakeSite {
	return &fakeSite{
		sessionStatus: http.StatusOK,
		sessionBody:   sessionHTML,
		captchaStatus: http.StatusOK,
		captchaBody:   fakePNG,
		geminiStatus:  http.StatusOK,
		geminiBody:    geminiOK,
		queryStatus:   http.StatusOK,
		queryType:     "text/html; charset=UTF-8",
		queryHTML:     func(string, int) string { return accessibleHTML },
	}
}

func (f *fakeSite) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	resp, err := f.respond(req)
	if err != nil {
		return nil, err
	}
	if f.dropBody != nil {
		if err := f.dropBody(req); err != nil {
			resp.Body = io.NopCloser(&failingReader{r: resp.Body, err: err})
		}
	}
	resp.Body = &fakeBody{Reader: resp.Body, closeErr: f.closeErr}
	return resp, nil
}

func (f *fakeSite) respond(req *http.Request) (*http.Response, error) {
	if req.URL.Host == "generativelanguage.googleapis.com" {
		return f.gemini(req)
	}
	f.userAgents = append(f.userAgents, req.Header.Get("User-Agent"))
	switch req.URL.Path {
	case QueryPath:
		if req.Method == http.MethodPost {
			return f.query(req)
		}
		f.sessionCalls++
		header := http.Header{"Set-Cookie": {"PHPSESSID=sess1; Path=/"}}
		return fakeResponse(req, f.sessionStatus, header, f.sessionBody), nil
	case CaptchaPath:
		f.captchaCookies = append(f.captchaCookies, req.Header.Get("Cookie"))
		header := http.Header{"Set-Cookie": {"captcha=c1; Path=/"}}
		return fakeResponse(req, f.captchaStatus, header, f.captchaBody), nil
	}
	return nil, fmt.Errorf("unexpected request: %s", req.URL)
}

func (f *fakeSite) gemini(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	if err := errors.Join(err, req.Body.Close()); err != nil {
		return nil, err
	}
	f.geminiCalls++
	f.geminiRequest = body
	f.geminiAPIKey = req.Header.Get("x-goog-api-key")
	f.geminiPath = req.URL.Path
	resp := fakeResponse(req, f.geminiStatus, f.geminiHeader, f.geminiBody)
	if f.geminiReadErr != nil {
		resp.Body = io.NopCloser(&failingReader{r: strings.NewReader(f.geminiBody), err: f.geminiReadErr})
	}
	return resp, nil
}

// fakeBody is a response body whose Close returns closeErr. Like a net/http
// body, it cannot be read after Close.
type fakeBody struct {
	io.Reader
	closeErr error
	closed   bool
}

func (b *fakeBody) Read(p []byte) (int, error) {
	if b.closed {
		return 0, http.ErrBodyReadAfterClose
	}
	return b.Reader.Read(p)
}

func (b *fakeBody) Close() error {
	b.closed = true
	return b.closeErr
}

// failingReader returns all data of r, then err in place of io.EOF, like a
// connection that drops after the last byte.
type failingReader struct {
	r   io.Reader
	err error
}

func (b *failingReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if errors.Is(err, io.EOF) {
		return n, b.err
	}
	return n, err
}

func (f *fakeSite) query(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	if err := req.Body.Close(); err != nil {
		return nil, err
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, err
	}
	domain := form.Get("domain_name")
	f.queries = append(f.queries, domain)
	if f.onQuery != nil {
		if err := f.onQuery(req.Context(), domain); err != nil {
			return nil, err
		}
	}
	header := http.Header{"Content-Type": {f.queryType}}
	if form.Get("csrf_token") != fakeToken {
		return fakeResponse(req, http.StatusOK, header, badTokenHTML), nil
	}
	// The site finds the right code of a CAPTCHA through the session cookies
	if form.Get("security_code") != fakeCode || !hasCookies(req, "PHPSESSID=sess1", "captcha=c1") {
		return fakeResponse(req, http.StatusOK, header, wrongCodeHTML), nil
	}
	return fakeResponse(req, f.queryStatus, header, f.queryHTML(domain, len(f.queries))), nil
}

// hasCookies reports whether the request holds each name=value pair.
func hasCookies(req *http.Request, pairs ...string) bool {
	for _, pair := range pairs {
		name, value, _ := strings.Cut(pair, "=")
		if cookie, err := req.Cookie(name); err != nil || cookie.Value != value {
			return false
		}
	}
	return true
}

func fakeResponse(req *http.Request, status int, header http.Header, body string) *http.Response {
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{
		StatusCode:    status,
		Header:        header,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

// useFakeSite routes both HTTP clients to the fake site for one test.
func useFakeSite(t *testing.T, f *fakeSite) {
	t.Helper()
	oldSecure, oldInsecure := secureClient, insecureClient
	secureClient = &http.Client{Transport: f}
	insecureClient = &http.Client{Transport: f}
	t.Cleanup(func() { secureClient, insecureClient = oldSecure, oldInsecure })
}

// isolate runs the test in an empty working directory with a test API key and
// restores the global state that run() changes.
func isolate(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	oldJSON, oldStderr, oldVerbose, oldArgs := jsonOutputMode, logsToStderr, verboseMode, os.Args
	t.Cleanup(func() {
		jsonOutputMode, logsToStderr, verboseMode, os.Args = oldJSON, oldStderr, oldVerbose, oldArgs
	})
	t.Setenv("GEMINI_API_KEY", "test-key")
	t.Setenv("GEMINI_MODEL", "")
	t.Setenv("GEMINI_MAX_TOKENS", "")
	t.Setenv("USER_AGENT", "")
	t.Setenv("RATE_LIMIT_DELAY", "1")
	setProxyEnv(t, "", "")
}

func testConfig() *Config {
	return &Config{
		GeminiAPIKey:    "test-key",
		GeminiModel:     DefaultGeminiModel,
		GeminiMaxTokens: DefaultMaxTokens,
		UserAgent:       DefaultUserAgent,
		RateLimitDelay:  1,
	}
}

func geminiJSON(t *testing.T, text, finishReason string) string {
	t.Helper()
	resp := GeminiResponse{Candidates: []GeminiCandidate{{
		Content:      GeminiContent{Parts: []GeminiPart{{Text: text}}},
		FinishReason: finishReason,
	}}}
	data, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal Gemini response: %v", err)
	}
	return string(data)
}

// captureOutput runs fn with os.Stdout and os.Stderr redirected to pipes and
// returns what fn wrote to each.
func captureOutput(t *testing.T, fn func()) (string, string) {
	t.Helper()
	outR, outW := newPipe(t)
	errR, errW := newPipe(t)
	outCh, errCh := drainPipe(t, outR), drainPipe(t, errR)
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outW, errW
	func() {
		defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
		fn()
	}()
	closeFile(t, outW)
	closeFile(t, errW)
	return <-outCh, <-errCh
}

func newPipe(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	return r, w
}

func drainPipe(t *testing.T, r *os.File) <-chan string {
	ch := make(chan string, 1)
	go func() {
		data, err := io.ReadAll(r)
		if err != nil {
			t.Errorf("read pipe: %v", err)
		}
		if err := r.Close(); err != nil {
			t.Errorf("close pipe reader: %v", err)
		}
		ch <- string(data)
	}()
	return ch
}

func closeFile(t *testing.T, f *os.File) {
	t.Helper()
	if err := f.Close(); err != nil {
		t.Fatalf("close %s: %v", f.Name(), err)
	}
}

// runCLI runs run() with the given arguments and returns its exit code, stdout
// and stderr.
func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	os.Args = append([]string{"gih-sorgu"}, args...)
	var code int
	stdout, stderr := captureOutput(t, func() { code = run() })
	return code, stdout, stderr
}

// decodeJSONStream decodes stdout as a sequence of JSON objects and fails the
// test when stdout holds anything else.
func decodeJSONStream(t *testing.T, stdout string) []map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(stdout))
	var objs []map[string]any
	for {
		var obj map[string]any
		err := dec.Decode(&obj)
		if errors.Is(err, io.EOF) {
			return objs
		}
		if err != nil {
			t.Fatalf("stdout is not a stream of JSON objects: %v\n%s", err, stdout)
		}
		objs = append(objs, obj)
	}
}

// assertJSONErrors checks that stdout holds exactly one JSON error object per
// wanted error code, in order.
func assertJSONErrors(t *testing.T, stdout string, wantCodes ...string) {
	t.Helper()
	objs := decodeJSONStream(t, stdout)
	if len(objs) != len(wantCodes) {
		t.Fatalf("got %d JSON objects, want %d:\n%s", len(objs), len(wantCodes), stdout)
	}
	for i, obj := range objs {
		if obj["status"] != false || obj["errorCode"] != wantCodes[i] {
			t.Fatalf("object %d = %v, want status false and errorCode %s", i, obj, wantCodes[i])
		}
	}
}

// ============================================================================
// CLI (run) BEHAVIOR
// ============================================================================

func TestRunExitCodesWithoutQuery(t *testing.T) {
	isolate(t)
	tests := []struct {
		name string
		args []string
		want int
	}{
		{"version", []string{"--version"}, ExitSuccess},
		{"help", []string{"--help"}, ExitSuccess},
		{"missing list file name", []string{"--liste"}, ExitInvalidArgs},
		{"list file not found", []string{"--liste", "missing.txt"}, ExitInvalidArgs},
		{"no valid domain", []string{"bad_domain.com"}, ExitInvalidArgs},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if code, _, _ := runCLI(t, tt.args...); code != tt.want {
				t.Fatalf("run(%v) = %d, want %d", tt.args, code, tt.want)
			}
		})
	}
}

// A wrong option must stop the program before it queries anything.
func TestRunRejectsWrongOptions(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string // text that the error names
	}{
		{"unknown option", []string{"example.com", "--jsno"}, "--jsno"},
		{"unknown short option", []string{"-x", "example.com"}, "-x"},
		{"option as list file", []string{"--liste", "--resume"}, "--liste"},
		{"empty list file", []string{"--liste", ""}, "--liste"},
		{"resume without domains", []string{"--resume"}, "domain"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolate(t)
			site := newFakeSite()
			useFakeSite(t, site)
			code, _, stderr := runCLI(t, tt.args...)
			if code != ExitInvalidArgs || !strings.Contains(stderr, tt.want) {
				t.Errorf("exit code = %d, stderr = %q; want %d and an error with %q", code, stderr, ExitInvalidArgs, tt.want)
			}

			code, stdout, _ := runCLI(t, append([]string{"--json"}, tt.args...)...)
			if code != ExitInvalidArgs {
				t.Errorf("exit code with --json = %d, want %d", code, ExitInvalidArgs)
			}
			assertJSONErrors(t, stdout, ErrorCodeInvalidArgs)
			if len(site.queries) != 0 {
				t.Errorf("queries = %v, want none", site.queries)
			}
		})
	}
}

func TestRunVersionPrintsVersion(t *testing.T) {
	isolate(t)
	_, stdout, _ := runCLI(t, "--version")
	if !strings.Contains(stdout, Version) || !strings.Contains(stdout, BuildCommit) {
		t.Fatalf("--version output %q does not name version %q and commit %q", stdout, Version, BuildCommit)
	}
}

func TestRunReportsStdinReadError(t *testing.T) {
	isolate(t)
	t.Setenv("GEMINI_API_KEY", "")
	stdin, writer := newPipe(t)
	closeFile(t, writer)
	closeFile(t, stdin)
	oldStdin := os.Stdin
	os.Stdin = stdin
	t.Cleanup(func() { os.Stdin = oldStdin })

	code, _, stderr := runCLI(t)
	if code != ExitConfigError {
		t.Fatalf("exit code = %d, want %d", code, ExitConfigError)
	}
	if !strings.Contains(stderr, os.ErrClosed.Error()) {
		t.Fatalf("stderr = %q, want the stdin read error %q", stderr, os.ErrClosed)
	}
}

func TestRunJSONErrorCodes(t *testing.T) {
	isolate(t)
	tests := []struct {
		name     string
		apiKey   string
		args     []string
		wantExit int
		wantCode string
	}{
		{"invalid domain", "test-key", []string{"--json", "bad_domain.com"}, ExitInvalidArgs, ErrorCodeInvalidArgs},
		{"list file not found", "test-key", []string{"--json", "--liste", "missing.txt"}, ExitInvalidArgs, ErrorCodeInvalidArgs},
		{"missing api key", "", []string{"--json", "example.com"}, ExitConfigError, ErrorCodeConfigError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GEMINI_API_KEY", tt.apiKey)
			code, stdout, _ := runCLI(t, tt.args...)
			if code != tt.wantExit {
				t.Fatalf("exit code = %d, want %d", code, tt.wantExit)
			}
			assertJSONErrors(t, stdout, tt.wantCode)
		})
	}
}

func TestRunJSONQueriesEachDomainOnce(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	useFakeSite(t, site)

	code, stdout, _ := runCLI(t, "--json", "example.com", "EXAMPLE.com", "example.org")
	if code != ExitSuccess {
		t.Fatalf("exit code = %d, want %d", code, ExitSuccess)
	}
	if got := strings.Join(site.queries, ","); got != "example.com,example.org" {
		t.Fatalf("queried %q, want each domain once", got)
	}
	for i, obj := range decodeJSONStream(t, stdout) {
		if obj["status"] != true || obj["parsed"] != true || obj["engelliMi"] != false {
			t.Fatalf("object %d = %v, want a parsed accessible result", i, obj)
		}
	}
	if site.sessionCalls != 1 {
		t.Fatalf("session requests = %d, want 1 because the session is reused", site.sessionCalls)
	}
	bp, err := loadBatchProgress("gih-sorgu-progress.json")
	if err != nil {
		t.Fatalf("load progress: %v", err)
	}
	if got := strings.Join(bp.Domains, ","); got != "example.com,example.org" {
		t.Fatalf("progress domains = %q, want both domains", got)
	}
}

func TestRunStopsRetryingOnGeminiAuthError(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	site.geminiStatus = http.StatusUnauthorized
	site.geminiBody = geminiAuthBody
	useFakeSite(t, site)

	code, stdout, _ := runCLI(t, "--json", "example.com")
	if code != ExitAPIError {
		t.Fatalf("exit code = %d, want %d", code, ExitAPIError)
	}
	if site.geminiCalls != 1 {
		t.Fatalf("Gemini calls = %d, want 1 because auth errors are not retried", site.geminiCalls)
	}
	assertJSONErrors(t, stdout, ErrorCodeAPIAuthError)
}

func TestRunStopsBatchAfterFiveGeminiFailures(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	site.geminiStatus = http.StatusUnauthorized
	site.geminiBody = geminiAuthBody
	useFakeSite(t, site)

	args := []string{"--json"}
	for i := 1; i <= 6; i++ {
		args = append(args, fmt.Sprintf("d%d.example.com", i))
	}
	code, stdout, _ := runCLI(t, args...)
	if code != ExitAPIError {
		t.Fatalf("exit code = %d, want %d", code, ExitAPIError)
	}
	if site.geminiCalls != 5 {
		t.Fatalf("Gemini calls = %d, want 5 before the batch stops", site.geminiCalls)
	}
	if site.sessionCalls != 1 {
		t.Fatalf("session requests = %d, want 1 because a Gemini failure keeps the session", site.sessionCalls)
	}
	codes := slices.Repeat([]string{ErrorCodeAPIAuthError}, 5)
	assertJSONErrors(t, stdout, append(codes, "BATCH_STOPPED")...)
}

func TestBatchStopsAfterFiveSiteFailuresInARow(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	useFakeSite(t, site)
	runner := &batchRunner{cfg: testConfig(), progress: &BatchProgress{}}
	// fail lets a query fail for real and reports whether the batch goes on
	fail := func() (ok bool) {
		captureOutput(t, func() {
			_, failure := runner.attempt(t.Context(), "example.com", 0)
			if failure == nil {
				t.Fatal("attempt succeeded, want a failure")
			}
			ok = runner.recordFailure("example.com", failure.err, time.Second)
		})
		return ok
	}

	answer := func(html string) func() {
		return func() { site.queryHTML = func(string, int) string { return html } }
	}
	steps := []struct {
		name    string
		prepare func()
		times   int
	}{
		{"refused domain, which concerns no other domain", answer(badDomainHTML), 6},
		{"rejected code", answer(wrongCodeHTML), 1},
		{"rejected session", answer(badTokenHTML), 1},
		{"unavailable query page", func() { site.queryStatus = http.StatusServiceUnavailable }, 1},
		{"blocked CAPTCHA", func() { site.captchaBody = "<html>Request Rejected</html>" }, 1},
	}
	for _, step := range steps {
		step.prepare()
		for range step.times {
			if !fail() {
				t.Fatalf("the batch stopped too early: %s", step.name)
			}
		}
	}
	if fail() || !strings.Contains(runner.stopReason, "guvenlinet.org.tr") {
		t.Errorf("stop reason = %q, want a stop that names the site after 5 failures", runner.stopReason)
	}
	if runner.exitCode != ExitNetworkError {
		t.Errorf("exit code = %d, want %d", runner.exitCode, ExitNetworkError)
	}
}

// The count agrees with the domains that --resume skips.
func TestInterruptedBatchCountsOnlyReadableResults(t *testing.T) {
	isolate(t)
	runner := &batchRunner{cfg: testConfig(), progress: &BatchProgress{}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, stderr := captureOutput(t, func() {
		runner.recordFailure("a.example.com", errors.New("sorgu başarısız: HTTP 503"), time.Second)
		runner.recordFailure("b.example.com", errors.New("sorgu başarısız: HTTP 503"), time.Second)
		runner.recordResult(&QueryResult{Domain: "c.example.com"}, time.Second)
		runner.recordResult(&QueryResult{Domain: "d.example.com", Parsed: true}, time.Second)
		if runner.runAll(ctx, []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"}) {
			t.Error("runAll = true for a cancelled context, want false")
		}
	})
	if want := "1/5 site tamamlandı, 2 hatalı, 1 bilinmiyor."; !strings.Contains(stderr, want) {
		t.Errorf("stderr does not contain %q:\n%s", want, stderr)
	}
}

// The seconds are always below 60, also after they are rounded.
func TestFormatDurationNearAFullMinute(t *testing.T) {
	for d, want := range map[time.Duration]string{
		59994 * time.Millisecond:  "59.99s",
		59996 * time.Millisecond:  "1m 0.0s",
		119940 * time.Millisecond: "1m 59.9s",
		119960 * time.Millisecond: "2m 0.0s",
	} {
		if got := formatDuration(d); got != want {
			t.Errorf("formatDuration(%s) = %q, want %q", d, got, want)
		}
	}
}

func TestCheckpointWarningsGoToStderr(t *testing.T) {
	const progressFile = "gih-sorgu-progress.json"
	isolate(t)
	useFakeSite(t, newFakeSite())
	// A directory can be neither read nor replaced
	if err := os.Mkdir(progressFile, 0700); err != nil {
		t.Fatal(err)
	}
	_, stdout, stderr := runCLI(t, "--resume", "example.com", "example.org")
	for _, warning := range []string{"İlerleme kaydedilemedi", progressFile + " okunamadı, üzerine yazılıyor"} {
		if strings.Contains(stdout, warning) || !strings.Contains(stderr, warning) {
			t.Errorf("warning %q is not only on stderr:\nstdout: %s\nstderr: %s", warning, stdout, stderr)
		}
	}
}

func TestQueryGivesUpAfterThreeAttempts(t *testing.T) {
	const delay = 20 * time.Millisecond
	calls := 0
	start := time.Now()
	_, err := queryWithRetries(t.Context(), func(context.Context, int) (string, *attemptFailure) {
		calls++
		return "", &attemptFailure{err: fmt.Errorf("failure %d", calls), delay: delay}
	})
	if calls != 3 || err == nil || err.Error() != "failure 3" {
		t.Errorf("%d attempts ended with %v, want 3 attempts and the last error", calls, err)
	}
	if elapsed := time.Since(start); elapsed < 2*delay {
		t.Errorf("3 attempts took %s, want a wait of %s before the second and the third", elapsed, delay)
	}
}

// A failed site request can mean that the session is broken.
func TestFailedSiteRequestDropsTheSession(t *testing.T) {
	tests := map[string]func(site *fakeSite){
		"CAPTCHA indirme başarısız: HTTP 503": func(site *fakeSite) { site.captchaStatus = http.StatusServiceUnavailable },
		"sorgu başarısız: HTTP 503":           func(site *fakeSite) { site.queryStatus = http.StatusServiceUnavailable },
	}
	for want, breakSite := range tests {
		t.Run(want, func(t *testing.T) {
			isolate(t)
			site := newFakeSite()
			useFakeSite(t, site)
			runner := &batchRunner{cfg: testConfig(), progress: &BatchProgress{}}
			captureOutput(t, func() {
				if _, failure := runner.attempt(t.Context(), "example.com", 0); failure != nil || runner.session == nil {
					t.Errorf("failure = %v with the session %v, want a success that keeps the session", failure, runner.session)
				}
				breakSite(site)
				_, failure := runner.attempt(t.Context(), "example.com", 0)
				if failure == nil || failure.err.Error() != want || runner.session != nil {
					t.Errorf("failure = %+v with the session %v, want %q and no session", failure, runner.session, want)
				}
			})
		})
	}
}

func TestTUIAttemptRefusesUnusableAnswers(t *testing.T) {
	tests := map[string]struct {
		prepare func(site *fakeSite)
		want    string
	}{
		"rejected code": {func(site *fakeSite) { site.queryHTML = func(string, int) string { return wrongCodeHTML } }, "CAPTCHA kodu hatalı"},
		"status":        {func(site *fakeSite) { site.queryStatus = http.StatusServiceUnavailable }, "HTTP 503"},
		"content type":  {func(site *fakeSite) { site.queryType = "text/plain" }, "text/plain"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			isolate(t)
			site := newFakeSite()
			tt.prepare(site)
			useFakeSite(t, site)
			_, failure := newTestModel().attemptQuery(t.Context(), "example.com", 0)
			if failure == nil || failure.permanent || !strings.Contains(failure.err.Error(), tt.want) {
				t.Errorf("failure = %+v, want one with %q that allows a retry", failure, tt.want)
			}
		})
	}
}

// A wait of up to 30 seconds without a word looks like a hang.
func TestRetryMessageNamesTheWait(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	useFakeSite(t, site)
	runner := &batchRunner{cfg: testConfig(), progress: &BatchProgress{}}
	attempt := func() (failure *attemptFailure) {
		captureOutput(t, func() { _, failure = runner.attempt(t.Context(), "example.com", 0) })
		if failure == nil {
			t.Fatal("attempt succeeded, want a failure")
		}
		return failure
	}

	site.geminiStatus, site.geminiHeader = http.StatusTooManyRequests, http.Header{"Retry-After": {"6"}}
	if failure := attempt(); failure.delay != 6*time.Second || !strings.Contains(failure.retryLog, "6.00s sonra") {
		t.Errorf("delay = %s with the message %q, want both to say 6 seconds", failure.delay, failure.retryLog)
	}
	site.captchaStatus = http.StatusServiceUnavailable
	if failure := attempt(); !strings.Contains(failure.retryLog, formatDuration(failure.delay)+" sonra") {
		t.Errorf("message = %q, want the wait of %s in it", failure.retryLog, failure.delay)
	}
}

func TestOnlyGeminiFailuresInARowStopTheBatch(t *testing.T) {
	isolate(t)
	geminiDown := &GeminiStageError{Inner: errors.New("HTTP 503")}
	rejected := errors.New("CAPTCHA kodu hatalı")
	runner := &batchRunner{cfg: testConfig(), progress: &BatchProgress{}}
	goesOn := func(err error) (ok bool) {
		captureOutput(t, func() { ok = runner.recordFailure("example.com", err, time.Second) })
		return ok
	}
	for i, err := range []error{geminiDown, geminiDown, geminiDown, geminiDown, rejected, geminiDown, geminiDown, geminiDown, geminiDown} {
		if !goesOn(err) {
			t.Fatalf("the batch stopped at failure %d, but no 5 Gemini failures came in a row", i+1)
		}
	}
	if goesOn(geminiDown) {
		t.Error("the batch goes on after 5 Gemini failures in a row")
	}
}

func TestSkippedInvalidDomainsAreReported(t *testing.T) {
	tests := []struct {
		name         string
		domains      []string
		geminiStatus int
		wantCode     int
		wantInvalid  []string
		wantObjects  int
	}{
		{"valid and invalid", []string{"example.com", "bad_name.example.com", "-x.example.com"}, 200, ExitInvalidArgs, []string{"bad_name.example.com", "-x.example.com"}, 3},
		{"only invalid", []string{"bad_name.example.com"}, 200, ExitInvalidArgs, []string{"bad_name.example.com"}, 1},
		{"invalid and failed", []string{"bad_name.example.com", "example.com"}, 403, ExitAPIError, []string{"bad_name.example.com"}, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolate(t)
			site := newFakeSite()
			site.geminiStatus = tt.geminiStatus
			useFakeSite(t, site)
			if err := os.WriteFile("sites.txt", []byte(strings.Join(tt.domains, "\n")), 0600); err != nil {
				t.Fatal(err)
			}
			code, stdout, _ := runCLI(t, "--json", "--liste", "sites.txt")
			objects := decodeJSONStream(t, stdout)
			if code != tt.wantCode || len(objects) != tt.wantObjects {
				t.Errorf("exit code = %d with %d objects, want %d with %d:\n%s", code, len(objects), tt.wantCode, tt.wantObjects, stdout)
			}
			var invalid []string
			for _, object := range objects {
				if object["errorCode"] == ErrorCodeInvalidArgs {
					invalid = append(invalid, fmt.Sprint(object["domain"]))
				}
			}
			if !slices.Equal(invalid, tt.wantInvalid) {
				t.Errorf("reported invalid domains = %v, want %v", invalid, tt.wantInvalid)
			}
		})
	}

	isolate(t)
	useFakeSite(t, newFakeSite())
	code, stdout, _ := runCLI(t, "example.com", "example.org", "bad_name.example.com")
	if code != ExitInvalidArgs || !strings.Contains(stdout, "Geçersiz: 1\n") {
		t.Errorf("exit code = %d, want %d and a summary with the invalid domain:\n%s", code, ExitInvalidArgs, stdout)
	}
}

func TestStoppedBatchReportsDomainsItDidNotQuery(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	site.geminiStatus, site.geminiBody = http.StatusUnauthorized, geminiAuthBody
	useFakeSite(t, site)
	var domains []string
	for i := range 7 {
		domains = append(domains, fmt.Sprintf("d%d.example.com", i))
	}

	_, stdout, _ := runCLI(t, append([]string{"--json"}, domains...)...)
	objects := decodeJSONStream(t, stdout)
	last := objects[len(objects)-1]
	if text, _ := last["error"].(string); last["domain"] != nil || !strings.Contains(text, "2 domain sorgulanmadı") {
		t.Errorf("last object = %v, want the stop without a domain and the 2 open domains", last)
	}

	_, stdout, stderr := runCLI(t, domains...)
	for _, want := range []string{"Hatalı: 5\n", "Sorgulanmadı: 2\n"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("summary does not contain %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stderr, "2 domain sorgulanmadı") {
		t.Errorf("stderr does not report the stop:\n%s", stderr)
	}

	// Every domain was queried, so nothing was stopped
	_, stdout, _ = runCLI(t, append([]string{"--json"}, domains[:5]...)...)
	assertJSONErrors(t, stdout, slices.Repeat([]string{ErrorCodeAPIAuthError}, 5)...)
}

func TestRunRetriesWithNewSessionAfterWrongCaptcha(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	site.queryHTML = func(_ string, call int) string {
		if call == 1 {
			return wrongCodeHTML
		}
		return accessibleHTML
	}
	useFakeSite(t, site)

	code, stdout, _ := runCLI(t, "--json", "example.com")
	if code != ExitSuccess {
		t.Fatalf("exit code = %d, want %d", code, ExitSuccess)
	}
	if site.geminiCalls != 2 || site.sessionCalls != 2 {
		t.Fatalf("Gemini calls = %d, sessions = %d, want 2 and 2", site.geminiCalls, site.sessionCalls)
	}
	if objs := decodeJSONStream(t, stdout); len(objs) != 1 || objs[0]["status"] != true {
		t.Fatalf("stdout = %s, want one successful result", stdout)
	}
}

func TestRunResumeSkipsCompletedDomains(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	useFakeSite(t, site)
	done := &BatchProgress{
		Domains: []string{"example.com"},
		Results: []*QueryResult{{Domain: "example.com", Parsed: true, AileProfili: "erisim", CocukProfili: "erisim"}},
	}
	if err := saveBatchProgress("gih-sorgu-progress.json", done); err != nil {
		t.Fatalf("save progress: %v", err)
	}

	if code, _, _ := runCLI(t, "--json", "--resume", "example.com", "example.org"); code != ExitSuccess {
		t.Fatalf("exit code = %d, want %d", code, ExitSuccess)
	}
	if got := strings.Join(site.queries, ","); got != "example.org" {
		t.Fatalf("queried %q, want only the remaining domain", got)
	}
	bp, err := loadBatchProgress("gih-sorgu-progress.json")
	if err != nil {
		t.Fatalf("load progress: %v", err)
	}
	if got := strings.Join(bp.Domains, ","); got != "example.com,example.org" {
		t.Fatalf("progress domains = %q, want both domains", got)
	}
}

func TestRunResumeQueriesUnreadableResultsAgain(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	site.queryHTML = func(domain string, _ int) string {
		if domain == "example.org" {
			return unknownHTML
		}
		return accessibleHTML
	}
	useFakeSite(t, site)
	if code, _, _ := runCLI(t, "--json", "example.com", "example.org"); code != ExitGeneralError {
		t.Errorf("exit code = %d, want %d for an unreadable answer", code, ExitGeneralError)
	}

	site.queries = nil
	site.queryHTML = func(string, int) string { return accessibleHTML }
	if code, _, _ := runCLI(t, "--json", "--resume", "example.com", "example.org"); code != ExitSuccess {
		t.Errorf("resume exit code = %d, want %d", code, ExitSuccess)
	}
	if got := strings.Join(site.queries, ","); got != "example.org" {
		t.Errorf("resume queried %q, want only the domain with the unreadable answer", got)
	}
}

// Version 1.1.3 and older stored unreadable results as completed.
func TestRunResumeIgnoresUnreadableResultsOfOldProgressFile(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	useFakeSite(t, site)
	old := &BatchProgress{
		Domains: []string{"example.com", "example.org"},
		Results: []*QueryResult{{Domain: "example.com"}, {Domain: "example.org", Parsed: true}},
	}
	if err := saveBatchProgress("gih-sorgu-progress.json", old); err != nil {
		t.Fatalf("save progress: %v", err)
	}

	runCLI(t, "--json", "--resume", "example.com", "example.org")
	if got := strings.Join(site.queries, ","); got != "example.com" {
		t.Fatalf("queried %q, want only the domain with the unreadable result", got)
	}
	bp, err := loadBatchProgress("gih-sorgu-progress.json")
	if err != nil {
		t.Fatalf("load progress: %v", err)
	}
	if got := strings.Join(bp.Domains, ","); got != "example.org,example.com" {
		t.Fatalf("progress domains = %q, want each domain once", got)
	}
}

func TestRunSingleQueryKeepsProgressOfBatch(t *testing.T) {
	isolate(t)
	useFakeSite(t, newFakeSite())
	runCLI(t, "--json", "example.com", "example.org")
	before, err := os.ReadFile("gih-sorgu-progress.json")
	if err != nil {
		t.Fatalf("read progress: %v", err)
	}

	if code, _, _ := runCLI(t, "--json", "example.net"); code != ExitSuccess {
		t.Fatalf("exit code = %d, want %d", code, ExitSuccess)
	}
	after, err := os.ReadFile("gih-sorgu-progress.json")
	if err != nil {
		t.Fatalf("read progress: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("progress = %s, want the progress of the batch: %s", after, before)
	}
}

func TestRunResumeWarnsAboutCorruptProgress(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	useFakeSite(t, site)
	if err := os.WriteFile("gih-sorgu-progress.json", []byte("{broken"), 0600); err != nil {
		t.Fatalf("write progress: %v", err)
	}

	code, _, stderr := runCLI(t, "--json", "--resume", "example.com", "example.org")
	if code != ExitSuccess || len(site.queries) != 2 {
		t.Errorf("exit code = %d, queries = %v; want a full run", code, site.queries)
	}
	if !strings.Contains(stderr, "gih-sorgu-progress.json") {
		t.Errorf("stderr = %q, want a warning that names the corrupt file", stderr)
	}
}

// waitForCancel blocks like a slow server until the request is cancelled.
func waitForCancel(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(3 * time.Second):
		return errors.New("the request was not cancelled")
	}
}

// interruptOn returns an onQuery hook that sends Ctrl+C to the program while
// the query of domain runs.
func interruptOn(domain string) func(context.Context, string) error {
	return func(ctx context.Context, queried string) error {
		if queried != domain {
			return nil
		}
		self, err := os.FindProcess(os.Getpid())
		if err != nil {
			return err
		}
		if err := self.Signal(os.Interrupt); err != nil {
			return err
		}
		return waitForCancel(ctx)
	}
}

func TestRunInterruptStopsRunningQuery(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows cannot send an interrupt to the own process")
	}
	isolate(t)
	site := newFakeSite()
	site.onQuery = interruptOn("example.org")
	useFakeSite(t, site)

	code, stdout, stderr := runCLI(t, "--json", "example.com", "example.org", "example.net")
	if code != 130 {
		t.Errorf("exit code = %d, want 130", code)
	}
	if got := strings.Join(site.queries, ","); got != "example.com,example.org" {
		t.Errorf("queries = %q, want no retry and no further domain", got)
	}
	if strings.Contains(stderr, "❌") {
		t.Errorf("stderr = %q, want no error for the interrupted domain", stderr)
	}
	objects := decodeJSONStream(t, stdout)
	if len(objects) != 2 || objects[1]["errorCode"] != "INTERRUPTED" || objects[1]["domain"] != nil {
		t.Errorf("stdout objects = %v, want one result and one INTERRUPTED error without a domain", objects)
	}

	site.onQuery, site.queries = nil, nil
	runCLI(t, "--json", "--resume", "example.com", "example.org", "example.net")
	if got := strings.Join(site.queries, ","); got != "example.org,example.net" {
		t.Errorf("resume queried %q, want the interrupted domain again", got)
	}
}

func TestRunInterruptOfSingleQuery(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows cannot send an interrupt to the own process")
	}
	isolate(t)
	site := newFakeSite()
	site.onQuery = interruptOn("example.com")
	useFakeSite(t, site)

	code, stdout, stderr := runCLI(t, "example.com")
	if code != 130 || len(site.queries) != 1 {
		t.Errorf("exit code = %d, queries = %v; want 130 after one query", code, site.queries)
	}
	if stdout != "" && strings.Contains(stdout, "ERİŞİLEBİLİR") {
		t.Errorf("stdout = %q, want no result", stdout)
	}
	if !strings.Contains(stderr+stdout, "İptal edildi") {
		t.Errorf("stderr = %q, want a cancellation message", stderr)
	}
}

func TestCancelEndsWaitBetweenAttempts(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	calls := 0
	_, err := queryWithRetries(ctx, func(context.Context, int) (string, *attemptFailure) {
		calls++
		cancel()
		return "", &attemptFailure{err: errors.New("boom"), delay: time.Second}
	})
	if calls != 1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("calls = %d, err = %v; want one attempt and context.Canceled", calls, err)
	}
}

func TestCancelEndsWaitBetweenDomains(t *testing.T) {
	isolate(t)
	useFakeSite(t, newFakeSite())
	cfg := testConfig()
	cfg.RateLimitDelay = 3000
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	runner := &batchRunner{cfg: cfg, progress: &BatchProgress{}}

	start := time.Now()
	captureOutput(t, func() { runner.runAll(ctx, []string{"example.com", "example.org"}) })
	if elapsed := time.Since(start); elapsed > 2*time.Second || len(runner.results) != 1 {
		t.Fatalf("elapsed = %s, results = %d; want an immediate stop after one result", elapsed, len(runner.results))
	}
}

func TestTUIEscCancelsRunningRequest(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	started := make(chan struct{}, MaxRetries)
	site.onQuery = func(ctx context.Context, _ string) error {
		started <- struct{}{}
		return waitForCancel(ctx)
	}
	useFakeSite(t, site)
	m := newTestModel()
	m.textInput.SetValue("example.com")
	m, cmd := press(t, m, keyMsg(tea.KeyEnter))

	done := make(chan tea.Msg, 1)
	go func() { done <- cmd() }()
	<-started
	m, _ = press(t, m, keyMsg(tea.KeyEsc))
	msg, ok := (<-done).(QueryMsg)
	if !ok || !errors.Is(msg.Error, context.Canceled) {
		t.Fatalf("message = %+v, want a cancelled query", msg)
	}
	if len(site.queries) != 1 || m.state != stateInput {
		t.Fatalf("queries = %v, state = %v; want no retry and the input screen", site.queries, m.state)
	}
}

// The connection to the site does not prove who wrote a text, so it must not
// control the terminal: OSC 52 writes to the clipboard, CSI 2J clears the screen.
func TestRemoteTextHasNoControlCharacters(t *testing.T) {
	const evil = "\x1b]52;c;ZWNobw==\x07\x1b[2J\u009b31m\x7fvisible\r\ntext"
	formError := strings.Replace(badTokenHTML, "Oturum", evil, 1)
	tests := map[string]func(site *fakeSite){
		"site message": func(site *fakeSite) {
			site.queryHTML = func(string, int) string { return resultHTML("✔ Erişilebilir", "✔ Erişilebilir", "success", evil) }
		},
		"form error":   func(site *fakeSite) { site.queryHTML = func(string, int) string { return formError } },
		"content type": func(site *fakeSite) { site.queryType = evil },
		"Gemini text":  func(site *fakeSite) { site.geminiStatus, site.geminiBody = http.StatusBadGateway, evil },
		"Gemini JSON": func(site *fakeSite) {
			site.geminiStatus = http.StatusBadGateway
			site.geminiBody = `{"error":{"status":"\u001b[2J","message":"\u001b]52;c;ZWNobw==\u0007visible\ntext"}}`
		},
	}
	for name, prepare := range tests {
		t.Run(name, func(t *testing.T) {
			isolate(t)
			site := newFakeSite()
			prepare(site)
			useFakeSite(t, site)
			runner := &batchRunner{cfg: testConfig(), progress: &BatchProgress{}}
			stdout, stderr := captureOutput(t, func() {
				html, failure := runner.attempt(t.Context(), "example.com", 0)
				if failure == nil {
					runner.recordResult(parseHTML(html, "example.com"), time.Second)
				}
			})
			output := strings.ReplaceAll(stdout+stderr, "\n", "")
			if i := strings.IndexFunc(output, unicode.IsControl); i >= 0 {
				t.Errorf("output holds the control character %q:\n%q", output[i:i+2], output)
			}
			if !regexp.MustCompile(`visible +text`).MatchString(output) {
				t.Errorf("output lost the visible text:\n%q", output)
			}
		})
	}
}

// slowTransport waits before each request.
type slowTransport struct {
	next  http.RoundTripper
	delay time.Duration
}

func (s slowTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	time.Sleep(s.delay)
	return s.next.RoundTrip(req)
}

func TestFailedDomainReportsItsDuration(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	site.geminiStatus, site.geminiBody = http.StatusUnauthorized, geminiAuthBody
	useFakeSite(t, site)
	secureClient = &http.Client{Transport: slowTransport{site, 30 * time.Millisecond}}

	_, stdout, _ := runCLI(t, "--json", "example.com")
	object := decodeJSONStream(t, stdout)[0]
	ms, ok := object["queryDuration"].(float64)
	if !ok || ms < 30 {
		t.Errorf("queryDuration = %v, want at least the 30 ms of the slow request", object["queryDuration"])
	}
	if want := formatDuration(time.Duration(ms) * time.Millisecond); object["queryDurationFormatted"] != want {
		t.Errorf("queryDurationFormatted = %v, want %q", object["queryDurationFormatted"], want)
	}
	_, _, stderr := runCLI(t, "example.com")
	if !regexp.MustCompile(`(?m)^❌ example\.com sorgulanırken hata \(\d+ms\): `).MatchString(stderr) {
		t.Errorf("text output has no duration:\n%s", stderr)
	}

	t.Setenv("GEMINI_API_KEY", "")
	_, stdout, _ = runCLI(t, "--json", "example.com")
	if strings.Contains(stdout, "queryDuration") {
		t.Errorf("an error without a query reports a duration:\n%s", stdout)
	}
}

// The errors go to stderr, without the [N/total] line that names the domain on
// stdout.
func TestAttemptMessagesNameTheDomain(t *testing.T) {
	tests := map[string]func(site *fakeSite){
		"CAPTCHA download": func(site *fakeSite) { site.captchaStatus = http.StatusForbidden },
		"Gemini":           func(site *fakeSite) { site.geminiStatus = http.StatusInternalServerError },
		"query":            func(site *fakeSite) { site.queryHTML = func(string, int) string { return badTokenHTML } },
		"wrong code":       func(site *fakeSite) { site.queryHTML = func(string, int) string { return wrongCodeHTML } },
	}
	for name, breakSite := range tests {
		t.Run(name, func(t *testing.T) {
			isolate(t)
			site := newFakeSite()
			breakSite(site)
			useFakeSite(t, site)
			runner := &batchRunner{cfg: testConfig(), progress: &BatchProgress{}}
			var failure *attemptFailure
			stdout, stderr := captureOutput(t, func() { _, failure = runner.attempt(t.Context(), "example.com", 0) })
			if failure == nil {
				t.Fatal("attempt succeeded, want a failure")
			}
			if !strings.Contains(failure.retryLog, "example.com") {
				t.Errorf("retry message = %q, want the domain in it", failure.retryLog)
			}
			for line := range strings.Lines(stdout + stderr) {
				if strings.ContainsAny(line, "❌⚠") && !strings.Contains(line, "example.com") {
					t.Errorf("message = %q, want the domain in it", line)
				}
			}
		})
	}
}

func TestDroppedAnswerIsNetworkError(t *testing.T) {
	for _, target := range []string{"GET " + QueryPath, "GET " + CaptchaPath, "POST " + QueryPath} {
		t.Run(target, func(t *testing.T) {
			isolate(t)
			site := newFakeSite()
			site.dropBody = func(req *http.Request) error {
				if req.Method+" "+req.URL.Path != target {
					return nil
				}
				return &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)}
			}
			useFakeSite(t, site)
			runner := &batchRunner{cfg: testConfig(), progress: &BatchProgress{}}
			var failure *attemptFailure
			captureOutput(t, func() { _, failure = runner.attempt(t.Context(), "example.com", 0) })
			if failure == nil {
				t.Fatal("attempt succeeded, want a failure")
			}
			if code := classifyError(failure.err); code != ErrorCodeNetworkError {
				t.Errorf("error code = %s, want %s", code, ErrorCodeNetworkError)
			}
			text := failure.err.Error()
			if !strings.Contains(text, "bağlantı sıfırlandı") || strings.Contains(text, "read") {
				t.Errorf("error = %q, want only the Turkish text", text)
			}
		})
	}
}

// The exit code of a failed domain says the same as its errorCode.
func TestExitCodeMatchesErrorCode(t *testing.T) {
	tests := []struct {
		err           error
		wantErrorCode string
		wantExit      int
	}{
		{errors.New("CAPTCHA kodu hatalı"), ErrorCodeCaptchaSolveError, ExitGeneralError},
		{errors.New("beklenmedik yanıt formatı: text/plain"), ErrorCodeGeneralError, ExitGeneralError},
		{errors.New("sorgu başarısız: HTTP 503"), ErrorCodeNetworkError, ExitNetworkError},
		{&GeminiStageError{Inner: errors.New("HTTP 503")}, ErrorCodeAPIError, ExitAPIError},
		{&GeminiStageError{Inner: errGeminiAuth}, ErrorCodeAPIAuthError, ExitAPIError},
	}
	isolate(t)
	jsonOutputMode = true
	for _, tt := range tests {
		runner := &batchRunner{cfg: testConfig(), progress: &BatchProgress{}}
		stdout, _ := captureOutput(t, func() { runner.recordFailure("example.com", tt.err, time.Second) })
		assertJSONErrors(t, stdout, tt.wantErrorCode)
		if runner.exitCode != tt.wantExit {
			t.Errorf("%s: exit code = %d, want %d", tt.wantErrorCode, runner.exitCode, tt.wantExit)
		}
	}
}

func TestBatchStopsWhenItsOutputFails(t *testing.T) {
	tests := map[string]struct {
		args         []string
		geminiStatus int
	}{
		"text result": {nil, http.StatusOK},
		"JSON result": {[]string{"--json"}, http.StatusOK},
		"JSON error":  {[]string{"--json"}, http.StatusForbidden},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			isolate(t)
			site := newFakeSite()
			site.geminiStatus = tt.geminiStatus
			useFakeSite(t, site)
			readOnly, err := os.Open(os.DevNull)
			if err != nil {
				t.Fatal(err)
			}
			defer closeFile(t, readOnly)

			os.Args = append(append([]string{"gih-sorgu"}, tt.args...), "example.com", "example.org")
			var code int
			_, stderr := captureOutput(t, func() {
				os.Stdout = readOnly // every write fails
				code = run()
			})
			if code == ExitSuccess || !strings.Contains(stderr, "Çıktı yazılamadı") {
				t.Errorf("exit code = %d, want an error that names the output:\n%s", code, stderr)
			}
			if site.geminiCalls != 1 {
				t.Errorf("queried domains = %d, want 1 before the batch stops", site.geminiCalls)
			}
			if _, err := os.Stat("gih-sorgu-progress.json"); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("checkpoint holds a result that nobody saw: %v", err)
			}
		})
	}
}

func TestResumeMessageCountsDomainsOfTheRun(t *testing.T) {
	isolate(t)
	useFakeSite(t, newFakeSite())
	old := &BatchProgress{}
	for _, domain := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		old.add(&QueryResult{Domain: domain, Parsed: true})
	}
	if err := saveBatchProgress("gih-sorgu-progress.json", old); err != nil {
		t.Fatal(err)
	}
	_, _, stderr := runCLI(t, "--resume", "A.example.com", "d.example.com", "e.example.com")
	if want := "Resume: 1/3 domain önceden tamamlanmış, 2 kaldı"; !strings.Contains(stderr, want) {
		t.Errorf("stderr does not contain %q:\n%s", want, stderr)
	}

	// Without the message an empty output looks like a failed run
	_, stdout, stderr := runCLI(t, "--json", "--resume", "a.example.com", "b.example.com")
	if want := "Resume: 2/2 domain önceden tamamlanmış, 0 kaldı"; stdout != "" || !strings.Contains(stderr, want) {
		t.Errorf("stdout = %q, stderr does not contain %q:\n%s", stdout, want, stderr)
	}
}

func TestBatchKeepsDomainsOfParallelBatch(t *testing.T) {
	const progressFile = "gih-sorgu-progress.json"
	for name, options := range map[string][]string{"resume": {"--json", "--resume"}, "new batch": {"--json"}} {
		t.Run(name, func(t *testing.T) {
			isolate(t)
			site := newFakeSite()
			// Another process saves its result while the second query runs
			site.onQuery = func(_ context.Context, domain string) error {
				if domain != "a2.example.com" {
					return nil
				}
				other, err := loadBatchProgress(progressFile)
				if err != nil {
					return err
				}
				other.add(&QueryResult{Domain: "b1.example.com", Parsed: true})
				return saveBatchProgress(progressFile, other)
			}
			useFakeSite(t, site)
			args := append(options, "a1.example.com", "a2.example.com", "a3.example.com")
			if code, stdout, stderr := runCLI(t, args...); code != ExitSuccess {
				t.Fatalf("exit code = %d, want %d:\n%s%s", code, ExitSuccess, stdout, stderr)
			}
			saved, err := loadBatchProgress(progressFile)
			if err != nil {
				t.Fatalf("read the checkpoint: %v", err)
			}
			slices.Sort(saved.Domains)
			if got := strings.Join(saved.Domains, " "); got != "a1.example.com a2.example.com a3.example.com b1.example.com" {
				t.Errorf("completed domains = %q, want those of both batches once", got)
			}
			if len(saved.Results) != len(saved.Domains) {
				t.Errorf("checkpoint holds %d results for %d domains", len(saved.Results), len(saved.Domains))
			}
		})
	}
}

func TestBatchStopsBeforeNextDomainWhenCancelled(t *testing.T) {
	isolate(t)
	useFakeSite(t, newFakeSite())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	runner := &batchRunner{cfg: testConfig(), progressFile: "progress.json", progress: &BatchProgress{}}

	finished := true
	_, stderr := captureOutput(t, func() {
		finished = runner.runAll(ctx, []string{"example.com", "example.org"})
	})
	if finished {
		t.Fatal("runAll reported a finished batch after cancellation")
	}
	if !strings.Contains(stderr, "0/2") {
		t.Fatalf("stderr = %q, want the completed count 0/2", stderr)
	}
	if len(runner.results) != 0 || len(runner.progress.Domains) != 0 {
		t.Fatalf("cancelled batch recorded results %v and progress %v", runner.results, runner.progress.Domains)
	}
	if _, err := os.Stat("progress.json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("progress file stat error = %v, want not exist", err)
	}
}

// The site marks a domain that nobody reviewed yet with ⚠ and a reviewed block
// with ✖. Both are closed in the child profile.
func TestRunShowsUnreviewedDomains(t *testing.T) {
	unreviewed := resultHTML("✔ Erişilebilir", "⚠ Erişilemez", "info", "Bu alan adı aile profilinde görüntülenmektedir.")
	tests := []struct {
		name string
		html string
		want bool
	}{
		{"unreviewed", unreviewed, true},
		{"blocked", blockedHTML, false},
		{"accessible", accessibleHTML, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolate(t)
			site := newFakeSite()
			site.queryHTML = func(string, int) string { return tt.html }
			useFakeSite(t, site)

			_, stdout, _ := runCLI(t, "--json", "example.com")
			objects := decodeJSONStream(t, stdout)
			if len(objects) != 1 || objects[0]["incelenmemis"] != tt.want {
				t.Fatalf("stdout objects = %v, want incelenmemis %v", objects, tt.want)
			}
			if blocked := objects[0]["cocukProfili"] == "engelli"; objects[0]["engelliMi"] != blocked {
				t.Fatalf("object = %v, want engelliMi unchanged", objects[0])
			}

			_, stdout, _ = runCLI(t, "example.com")
			m := newTestModel()
			m.state, m.result = stateResult, parseHTML(tt.html, "example.com")
			for name, output := range map[string]string{"text": stdout, "TUI": m.render()} {
				if got := strings.Contains(output, "Engelli (henüz incelenmemiş)"); got != tt.want {
					t.Errorf("%s output names an unreviewed domain: %v, want %v\n%s", name, got, tt.want, output)
				}
			}
		})
	}
}

func TestRunTextSummaryCountsResults(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	site.queryHTML = func(domain string, _ int) string {
		switch domain {
		case "example.com":
			return blockedHTML
		case "example.org":
			return accessibleHTML
		}
		return unknownHTML
	}
	useFakeSite(t, site)

	code, stdout, _ := runCLI(t, "example.com", "example.org", "example.net")
	if code != ExitGeneralError {
		t.Fatalf("exit code = %d, want %d because one answer was not readable", code, ExitGeneralError)
	}
	for _, want := range []string{"Engelli: 1", "Erişilebilir: 1", "Bilinmiyor: 1"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("summary does not contain %q:\n%s", want, stdout)
		}
	}
}

// ============================================================================
// SESSION, CAPTCHA AND GEMINI
// ============================================================================

func TestGetCaptchaSession(t *testing.T) {
	isolate(t)
	tests := []struct {
		name         string
		session      *SessionCache
		wantSessions int
	}{
		{"new session when none", nil, 1},
		{"fresh session reused", &SessionCache{Cookies: map[string]*http.Cookie{"PHPSESSID": {Name: "PHPSESSID", Value: "old"}}, LastUpdate: time.Now()}, 0},
		{"stale session renewed", &SessionCache{Cookies: map[string]*http.Cookie{"PHPSESSID": {Name: "PHPSESSID", Value: "old"}}, LastUpdate: time.Now().Add(-SessionTTL - time.Minute)}, 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			site := newFakeSite()
			useFakeSite(t, site)
			res, err := getCaptcha(t.Context(), testConfig(), tt.session)
			if err != nil {
				t.Fatalf("getCaptcha returned error: %v", err)
			}
			if site.sessionCalls != tt.wantSessions {
				t.Fatalf("session requests = %d, want %d", site.sessionCalls, tt.wantSessions)
			}
			if res.Session.Cookies["PHPSESSID"] == nil || res.Session.Cookies["captcha"] == nil || string(res.ImageBuffer) != site.captchaBody {
				t.Fatalf("result = %+v, want session and CAPTCHA cookies and the image bytes", res)
			}
		})
	}
}

func TestRequestsCarryImageAndSettings(t *testing.T) {
	isolate(t)
	t.Setenv("USER_AGENT", "test-agent/1.0")
	t.Setenv("GEMINI_MAX_TOKENS", "77")
	site := newFakeSite()
	useFakeSite(t, site)
	if code, stdout, _ := runCLI(t, "--json", "example.com"); code != ExitSuccess {
		t.Fatalf("exit code = %d, want %d:\n%s", code, ExitSuccess, stdout)
	}

	if got := strings.Join(site.userAgents, ","); got != "test-agent/1.0,test-agent/1.0,test-agent/1.0" {
		t.Errorf("User-Agent of the site requests = %q, want the configured one on all three", got)
	}
	var sent struct {
		Contents []struct {
			Parts []struct {
				Text       string `json:"text"`
				InlineData struct {
					MimeType string `json:"mime_type"`
					Data     []byte `json:"data"` // base64 in JSON
				} `json:"inline_data"`
			} `json:"parts"`
		} `json:"contents"`
		GenerationConfig struct {
			MaxOutputTokens int `json:"maxOutputTokens"`
		} `json:"generationConfig"`
	}
	if err := json.Unmarshal(site.geminiRequest, &sent); err != nil {
		t.Fatalf("decode the Gemini request: %v", err)
	}
	if len(sent.Contents) != 1 || len(sent.Contents[0].Parts) != 2 {
		t.Fatalf("Gemini request = %s, want one content with the prompt and the image", site.geminiRequest)
	}
	prompt, image := sent.Contents[0].Parts[0], sent.Contents[0].Parts[1].InlineData
	if !strings.Contains(prompt.Text, "CAPTCHA") {
		t.Errorf("prompt = %q, want the question about the CAPTCHA", prompt.Text)
	}
	if image.MimeType != "image/png" || string(image.Data) != fakePNG {
		t.Errorf("image = %s %q, want the downloaded CAPTCHA", image.MimeType, image.Data)
	}
	if sent.GenerationConfig.MaxOutputTokens != 77 {
		t.Errorf("maxOutputTokens = %d, want 77", sent.GenerationConfig.MaxOutputTokens)
	}
}

func TestSorgulaSiteReportsRejectedToken(t *testing.T) {
	isolate(t)
	useFakeSite(t, newFakeSite())
	session := &SessionCache{CSRFToken: "expired", LastUpdate: time.Now()}
	_, err := sorgulaSite(t.Context(), "example.com", "AB12CD", session, testConfig())
	if err == nil || !strings.Contains(err.Error(), "Oturum güvenliği doğrulaması başarısız oldu") {
		t.Fatalf("sorgulaSite error = %v, want the message of the site", err)
	}
	if got := classifyError(err); got != ErrorCodeNetworkError {
		t.Fatalf("classifyError(%q) = %s, want %s", err, got, ErrorCodeNetworkError)
	}
}

// verboseLine matches a line of --verbose: time, level and text.
var verboseLine = regexp.MustCompile(`(?m)^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}\S+ (INFO|WARN|ERROR) (.+)$`)

func TestVerboseDescribesRequests(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	useFakeSite(t, site)
	_, _, quiet := runCLI(t, "--json", "example.com")
	if lines := verboseLine.FindAllString(quiet, -1); len(lines) != 0 {
		t.Errorf("output without --verbose holds %q", lines)
	}

	code, stdout, stderr := runCLI(t, "--json", "--verbose", "example.com")
	if code != ExitSuccess || len(decodeJSONStream(t, stdout)) != 1 {
		t.Fatalf("exit code = %d, stdout = %s; want %d and only the result", code, stdout, ExitSuccess)
	}
	lines := verboseLine.FindAllStringSubmatch(stderr, -1)
	// One line for each request with the address, status, size and duration
	want := []string{
		fmt.Sprintf(`GET %s%s: HTTP 200, %d byte, \d+ms`, BaseURL, QueryPath, len(sessionHTML)),
		fmt.Sprintf(`GET %s%s: HTTP 200, %d byte, \d+ms`, BaseURL, CaptchaPath, len(fakePNG)),
		fmt.Sprintf(`POST https://generativelanguage\.googleapis\.com/\S+: HTTP 200, %d byte, \d+ms`, len(geminiOK)),
		fmt.Sprintf(`POST %s%s: HTTP 200, %d byte, \d+ms`, BaseURL, QueryPath, len(accessibleHTML)),
	}
	if len(lines) != len(want) {
		t.Fatalf("got %d verbose lines, want one for each of the %d requests:\n%s", len(lines), len(want), stderr)
	}
	for i, line := range lines {
		if !regexp.MustCompile(`^INFO ` + want[i] + `$`).MatchString(line[1] + " " + line[2]) {
			t.Errorf("line %d = %q, want INFO %s", i, line[0], want[i])
		}
	}
	for _, secret := range []string{"test-key", fakeToken, "sess1", "captcha=c1"} {
		if strings.Contains(stdout+stderr, secret) {
			t.Errorf("output holds the secret %q:\n%s", secret, stderr)
		}
	}
}

func TestVerboseMarksFailures(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	site.geminiStatus, site.geminiBody = http.StatusUnauthorized, geminiAuthBody
	useFakeSite(t, site)
	code, stdout, stderr := runCLI(t, "--verbose", "example.com")
	if code != ExitAPIError || verboseLine.MatchString(stdout) {
		t.Errorf("exit code = %d, stdout = %s; want %d and the verbose lines on stderr", code, stdout, ExitAPIError)
	}
	if !regexp.MustCompile(`(?m)^\S+ WARN POST .*HTTP 401`).MatchString(stderr) {
		t.Errorf("stderr has no WARN line for HTTP 401:\n%s", stderr)
	}
	if !regexp.MustCompile(`(?m)^\S+ WARN .*1/3.*bad key`).MatchString(stderr) {
		t.Errorf("stderr has no WARN line for the failed attempt:\n%s", stderr)
	}

	site.onQuery = func(context.Context, string) error { return errors.New("connection cut") }
	verboseMode = true
	_, stderr = captureOutput(t, func() {
		if _, err := sorgulaSite(t.Context(), "example.com", fakeCode, &SessionCache{}, testConfig()); err == nil {
			t.Error("sorgulaSite returned no error for a cut connection")
		}
	})
	if !regexp.MustCompile(`(?m)^\S+ ERROR POST .*connection cut`).MatchString(stderr) {
		t.Errorf("stderr has no ERROR line for the cut connection:\n%s", stderr)
	}
}

// The interactive mode draws on the terminal, so --verbose cannot start it.
func TestVerboseNeedsADomain(t *testing.T) {
	isolate(t)
	if code, _, stderr := runCLI(t, "--verbose"); code != ExitInvalidArgs || !strings.Contains(stderr, "domain bulunamadı") {
		t.Errorf("exit code = %d, stderr = %s; want %d and the missing domain", code, stderr, ExitInvalidArgs)
	}
}

// Anybody in the network path can write the answer of the site, and the program
// keeps its message in the checkpoint and in the history.
func TestLongSiteMessagesAreCut(t *testing.T) {
	for name, char := range map[string]string{"escaped in JSON": ">", "two bytes": "ş"} {
		long := strings.Repeat(char, 1_000_000)
		t.Run("result, "+name, func(t *testing.T) {
			isolate(t)
			site := newFakeSite()
			site.queryHTML = func(string, int) string { return resultHTML("✔ Erişilebilir", "✔ Erişilebilir", "info", long) }
			useFakeSite(t, site)
			code, stdout, _ := runCLI(t, "--json", "example.com", "example.org")
			if code != ExitSuccess || len(stdout) > 100_000 {
				t.Errorf("exit code = %d with %d bytes of output, want %d with a short message", code, len(stdout), ExitSuccess)
			}
			info, err := os.Stat("gih-sorgu-progress.json")
			if err != nil {
				t.Fatalf("stat checkpoint: %v", err)
			}
			if info.Size() > 100_000 {
				t.Errorf("checkpoint = %d bytes for 2 domains, want below 100 KB", info.Size())
			}
			message := deref(parseHTML(site.queryHTML("", 0), "example.com").Mesaj)
			if message != strings.Repeat(char, 1000)+"…" {
				t.Errorf("message has %d characters, want the first 1000 and an ellipsis", len([]rune(message)))
			}
		})
		t.Run("form error, "+name, func(t *testing.T) {
			isolate(t)
			site := newFakeSite()
			site.queryHTML = func(string, int) string {
				return `<div class="alert alert-danger" role="alert"><ul style="margin:0;"><li>` + long + `</li></ul></div>` + sessionHTML
			}
			useFakeSite(t, site)
			captcha, err := getCaptcha(t.Context(), testConfig(), nil)
			if err != nil {
				t.Fatalf("getCaptcha returned error: %v", err)
			}
			_, err = sorgulaSite(t.Context(), "example.com", fakeCode, captcha.Session, testConfig())
			if err == nil || !strings.HasSuffix(err.Error(), ": "+strings.Repeat(char, 1000)+"…") {
				t.Errorf("error has %d characters, want the first 1000 of the message and an ellipsis", len([]rune(fmt.Sprint(err))))
			}
		})
	}
}

func TestGetCaptchaSendsSessionCookie(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	useFakeSite(t, site)
	session := &SessionCache{Cookies: map[string]*http.Cookie{"PHPSESSID": {Name: "PHPSESSID", Value: "old"}}, LastUpdate: time.Now()}
	if _, err := getCaptcha(t.Context(), testConfig(), session); err != nil {
		t.Fatalf("getCaptcha returned error: %v", err)
	}
	if len(site.captchaCookies) != 1 || site.captchaCookies[0] != "PHPSESSID=old" {
		t.Fatalf("CAPTCHA Cookie headers = %q, want [PHPSESSID=old]", site.captchaCookies)
	}
}

func TestGetCaptchaRejectsBadResponses(t *testing.T) {
	isolate(t)
	tests := []struct {
		name  string
		setup func(f *fakeSite)
	}{
		{"session http error", func(f *fakeSite) { f.sessionStatus = http.StatusInternalServerError }},
		{"captcha http error", func(f *fakeSite) { f.captchaStatus = http.StatusServiceUnavailable }},
		{"waf block page", func(f *fakeSite) { f.captchaBody = "<html>Request Rejected</html>" }},
		{"page without a csrf token", func(f *fakeSite) { f.sessionBody = unknownHTML }},
		{"not a png", func(f *fakeSite) { f.captchaBody = "GIF89a" }},
		{"empty body", func(f *fakeSite) { f.captchaBody = "" }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			site := newFakeSite()
			tt.setup(site)
			useFakeSite(t, site)
			_, err := getCaptcha(t.Context(), testConfig(), nil)
			if err == nil {
				t.Fatalf("getCaptcha returned nil error, want a failure")
			}
			if got := classifyError(err); got != ErrorCodeNetworkError {
				t.Fatalf("classifyError(%q) = %s, want %s", err, got, ErrorCodeNetworkError)
			}
		})
	}
}

func TestSolveCaptchaWithGeminiCleansCode(t *testing.T) {
	isolate(t)
	tests := []struct{ text, want string }{
		{" ab-C1 2x\n", "abC12x"},
		{"abcd", "abcd"},
		{"abcdefgh", "abcdefgh"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			site := newFakeSite()
			site.geminiBody = geminiJSON(t, tt.text, "STOP")
			useFakeSite(t, site)
			got, err := solveCaptchaWithGemini(t.Context(), []byte{0xFF, 0xD8}, testConfig())
			if err != nil || got != tt.want {
				t.Fatalf("solveCaptchaWithGemini = %q, %v; want %q", got, err, tt.want)
			}
			if site.geminiAPIKey != "test-key" || !strings.Contains(site.geminiPath, DefaultGeminiModel) {
				t.Fatalf("request key %q path %q, want the configured key and model", site.geminiAPIKey, site.geminiPath)
			}
		})
	}
}

func TestSolveCaptchaWithGeminiErrors(t *testing.T) {
	isolate(t)
	longBody := strings.Repeat("x", 300)
	tests := []struct {
		name   string
		status int
		header http.Header
		body   func(t *testing.T) string
		check  func(t *testing.T, err error)
	}{
		{"quota with retry-after", 429, http.Header{"Retry-After": {"7"}}, fixedBody(`{}`), wantRetryAfter(7 * time.Second)},
		{"quota with a day of retry-after", 429, http.Header{"Retry-After": {"86400"}}, fixedBody(`{}`), wantRetryAfter(MaxRetryDelay)},
		{"quota with an overflowing retry-after", 429, http.Header{"Retry-After": {"9223372036854775807"}}, fixedBody(`{}`), wantRetryAfter(MaxRetryDelay)},
		{"quota without retry-after", 429, nil, fixedBody(`{}`), wantRetryAfter(0)},
		{"quota with a delay in the body", 429, nil, retryInfoBody(`"20s"`), wantRetryAfter(20 * time.Second)},
		{"quota with a fraction in the body", 429, nil, retryInfoBody(`"2.5s"`), wantRetryAfter(2500 * time.Millisecond)},
		{"quota with a day in the body", 429, nil, retryInfoBody(`"86400s"`), wantRetryAfter(MaxRetryDelay)},
		{"quota with a negative delay in the body", 429, nil, retryInfoBody(`"-5s"`), wantRetryAfter(0)},
		{"quota with an unreadable delay in the body", 429, nil, retryInfoBody(`"soon"`), wantRetryAfter(0)},
		{"quota with a number in the body", 429, nil, retryInfoBody(`20`), wantRetryAfter(0)},
		{"quota with header and body", 429, http.Header{"Retry-After": {"7"}}, retryInfoBody(`"20s"`), wantRetryAfter(7 * time.Second)},
		{"unauthorized", 401, nil, fixedBody(geminiAuthBody), wantPermanent},
		{"invalid key", 400, nil, fixedBody(geminiInvalidKeyBody), wantPermanent},
		{"forbidden", 403, nil, fixedBody(`{}`), wantPermanent},
		{"server error with json message", 500, nil, fixedBody(`{"error":{"message":"backend down","status":"INTERNAL"}}`), wantErrorText("backend down", "INTERNAL")},
		{"server error with long text", 500, nil, fixedBody(longBody), wantPreview(longBody)},
		{"safety block", 200, nil, fixedBody(`{"promptFeedback":{"blockReason":"SAFETY"}}`), wantErrorText("SAFETY")},
		{"no candidates", 200, nil, fixedBody(`{"candidates":[]}`), nil},
		{"truncated answer", 200, nil, geminiBody("ABCD12", "MAX_TOKENS"), wantErrorText("MAX_TOKENS")},
		{"empty text", 200, nil, geminiBody("", "STOP"), nil},
		{"code too short", 200, nil, geminiBody("ab1", "STOP"), nil},
		{"code too long", 200, nil, geminiBody("abcdefghi", "STOP"), nil},
		{"invalid json", 200, nil, fixedBody("not json"), nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			site := newFakeSite()
			site.geminiStatus, site.geminiHeader, site.geminiBody = tt.status, tt.header, tt.body(t)
			useFakeSite(t, site)
			code, err := solveCaptchaWithGemini(t.Context(), []byte{0xFF, 0xD8}, testConfig())
			if err == nil {
				t.Fatalf("solveCaptchaWithGemini = %q, nil; want an error", code)
			}
			if tt.check != nil {
				tt.check(t, err)
			}
		})
	}
}

// retryInfoBody returns a quota error in the form of the Gemini API with the
// given JSON value as the retry delay.
func retryInfoBody(delay string) func(t *testing.T) string {
	return fixedBody(`{"error":{"code":429,"message":"quota","status":"RESOURCE_EXHAUSTED","details":[` +
		`{"@type":"type.googleapis.com/google.rpc.Help","links":[]},` +
		`{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":` + delay + `}]}}`)
}

// Google asks clients to repeat a request only after 408, 429 and 5xx.
func TestGeminiClientErrorsArePermanent(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	site.geminiBody = `{"error":{"message":"model not found","status":"NOT_FOUND"}}`
	useFakeSite(t, site)
	for status, want := range map[int]bool{400: true, 402: true, 404: true, 408: false, 429: false, 500: false, 503: false} {
		site.geminiStatus = status
		_, err := solveCaptchaWithGemini(t.Context(), []byte(fakePNG), testConfig())
		if err == nil || isPermanentError(err) != want {
			t.Errorf("HTTP %d: error = %v, want permanent %v", status, err, want)
		}
		if code := classifyError(err); code != ErrorCodeAPIError {
			t.Errorf("HTTP %d: error code = %s, want %s", status, code, ErrorCodeAPIError)
		}
	}

	site.geminiStatus, site.geminiCalls = http.StatusNotFound, 0
	code, stdout, _ := runCLI(t, "--json", "example.com")
	if code != ExitAPIError || site.geminiCalls != 1 {
		t.Errorf("exit code = %d after %d Gemini calls, want %d after 1", code, site.geminiCalls, ExitAPIError)
	}
	assertJSONErrors(t, stdout, ErrorCodeAPIError)
}

// Google asks clients to wait as long as a quota error says, and to back off
// exponentially after other transient errors.
func TestDelayAfterGeminiFailure(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		body     func(t *testing.T) string
		retry    int
		min, max time.Duration
	}{
		{"quota with a delay", 429, retryInfoBody(`"20s"`), 0, 20 * time.Second, 20 * time.Second},
		{"first outage", 503, fixedBody(`{}`), 0, time.Second, 1200 * time.Millisecond},
		{"third outage", 503, fixedBody(`{}`), 2, 4 * time.Second, 4800 * time.Millisecond},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolate(t)
			site := newFakeSite()
			site.geminiStatus, site.geminiBody = tt.status, tt.body(t)
			useFakeSite(t, site)
			runner := &batchRunner{cfg: testConfig(), progress: &BatchProgress{}}
			captureOutput(t, func() {
				_, batch := runner.attempt(t.Context(), "example.com", tt.retry)
				_, tui := newTestModel().attemptQuery(t.Context(), "example.com", tt.retry)
				for name, failure := range map[string]*attemptFailure{"batch": batch, "TUI": tui} {
					if failure == nil || failure.delay < tt.min || failure.delay > tt.max {
						t.Errorf("%s failure = %+v, want a delay from %v to %v", name, failure, tt.min, tt.max)
					}
				}
			})
		})
	}
}

// Every failure of the Gemini stage is an API error for scripts.
func TestGeminiFailuresAreAPIErrors(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		body     func(t *testing.T) string
		wantCode string
	}{
		{"unauthorized", 401, fixedBody(geminiAuthBody), ErrorCodeAPIAuthError},
		{"forbidden", 403, fixedBody(`{}`), ErrorCodeAPIAuthError},
		{"invalid key", 400, fixedBody(geminiInvalidKeyBody), ErrorCodeAPIAuthError},
		{"other bad request", 400, fixedBody(`{"error":{"code":400,"message":"API_KEY_INVALID","status":"INVALID_ARGUMENT","details":["x",{"reason":"OTHER"}]}}`), ErrorCodeAPIError},
		{"quota", 429, fixedBody(`{}`), ErrorCodeAPIError},
		{"server error", 500, fixedBody(`{}`), ErrorCodeAPIError},
		{"truncated answer", 200, geminiBody("AB", "MAX_TOKENS"), ErrorCodeAPIError},
		{"safety block", 200, fixedBody(`{"promptFeedback":{"blockReason":"SAFETY"}}`), ErrorCodeAPIError},
		{"invalid json", 200, fixedBody("not json"), ErrorCodeAPIError},
		{"unusable code", 200, geminiBody("ab1", "STOP"), ErrorCodeAPIError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolate(t)
			site := newFakeSite()
			site.geminiStatus, site.geminiBody = tt.status, tt.body(t)
			useFakeSite(t, site)
			_, err := solveCaptchaWithGemini(t.Context(), []byte(fakePNG), testConfig())
			if got := classifyError(err); got != tt.wantCode {
				t.Errorf("classifyError(%v) = %s, want %s", err, got, tt.wantCode)
			}

			runner := &batchRunner{}
			captureOutput(t, func() { runner.recordFailure("example.com", err, time.Second) })
			if runner.exitCode != ExitAPIError || runner.failingService != "Gemini API" {
				t.Errorf("exit code = %d, failed service = %q; want %d and Gemini", runner.exitCode, runner.failingService, ExitAPIError)
			}
		})
	}
}

func TestSolveCaptchaWithGeminiReportsBodyReadError(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	site.geminiReadErr = errors.New("connection reset by peer")
	useFakeSite(t, site)
	code, err := solveCaptchaWithGemini(t.Context(), []byte{0xFF, 0xD8}, testConfig())
	if err == nil {
		t.Fatalf("solveCaptchaWithGemini = %q, nil; want the body read error", code)
	}
	if got := classifyError(err); got != ErrorCodeAPIError {
		t.Fatalf("classifyError(%q) = %s, want %s", err, got, ErrorCodeAPIError)
	}
}

func TestDecompressResponseLimitsDecompressedSize(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(make([]byte, 4*MaxHTMLBodySize)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}

	got, err := decompressResponse(&buf, "gzip")
	if err != nil {
		t.Fatalf("decompressResponse error: %v", err)
	}
	if len(got) > MaxHTMLBodySize {
		t.Fatalf("decompressed %d bytes, want at most %d", len(got), MaxHTMLBodySize)
	}
}

func TestSaveHistoryKeepsBackupWhenHistoryIsUnreadable(t *testing.T) {
	isolate(t)
	const backup = `{"version":"1","items":[{"domain":"example.com"}]}`
	if err := os.WriteFile("history.json.bak", []byte(backup), 0600); err != nil {
		t.Fatalf("write backup: %v", err)
	}
	// A directory opens but cannot be read, like a file on a failing disk.
	if err := os.Mkdir("history.json", 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	if err := saveHistory([]HistoryItem{{Domain: "example.org"}}); err == nil {
		t.Error("saveHistory error = nil, want a rename error")
	}
	got, err := os.ReadFile("history.json.bak")
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if string(got) != backup {
		t.Errorf("backup = %q, want it unchanged", got)
	}
	leftovers, err := filepath.Glob("*.tmp")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	if len(leftovers) != 0 {
		t.Errorf("temp files left behind: %v", leftovers)
	}
}

// A directory from somebody else can hold links at every name that can be
// guessed. A save must not write through them.
func TestSavesDoNotFollowPreparedLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symbolic link needs extra rights on Windows")
	}
	const victimText = "content of the user"
	tests := []struct {
		link string
		save func(t *testing.T)
	}{
		{"sites.txt.progress.json.tmp", func(t *testing.T) {
			useFakeSite(t, newFakeSite())
			writeFile(t, "sites.txt", "example.com\nexample.org\n")
			if code, _, _ := runCLI(t, "--json", "--liste", "sites.txt"); code != ExitSuccess {
				t.Errorf("exit code = %d, want %d", code, ExitSuccess)
			}
		}},
		{"history.json.tmp", saveOneHistoryItem},
		{"history.json.bak.tmp", saveOneHistoryItem},
	}

	for _, tt := range tests {
		t.Run(tt.link, func(t *testing.T) {
			isolate(t)
			victim := filepath.Join(t.TempDir(), "victim")
			writeFile(t, victim, victimText)
			if err := os.Symlink(victim, tt.link); err != nil {
				t.Fatalf("symlink: %v", err)
			}
			tt.save(t)
			got, err := os.ReadFile(victim)
			if err != nil {
				t.Fatalf("read victim: %v", err)
			}
			if string(got) != victimText {
				t.Errorf("file behind the link = %q, want it unchanged", got)
			}
		})
	}
}

// saveOneHistoryItem saves the history over an existing file, so the backup is
// written too.
func saveOneHistoryItem(t *testing.T) {
	writeFile(t, "history.json", `{"version":"1","items":[{"domain":"example.com"}]}`)
	if err := saveHistory([]HistoryItem{{Domain: "example.org"}}); err != nil {
		t.Errorf("saveHistory: %v", err)
	}
	assertHistoryFile(t, "example.org")
}

func writeFile(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), 0600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func TestHistoryKeepsOneItemPerDomain(t *testing.T) {
	isolate(t)
	var items []HistoryItem
	for i := range maxHistoryItems + 5 {
		items = upsertHistory(items, HistoryItem{Domain: fmt.Sprintf("d%03d.example.com", i)})
	}
	items = upsertHistory(items, HistoryItem{Domain: "D050.example.com", Error: "boom"})
	if err := saveHistory(items); err != nil {
		t.Fatalf("saveHistory: %v", err)
	}

	loaded := loadHistory()
	if len(loaded) != maxHistoryItems {
		t.Fatalf("history holds %d items, want %d", len(loaded), maxHistoryItems)
	}
	seen := 0
	for _, item := range loaded {
		if strings.EqualFold(item.Domain, "d050.example.com") {
			seen++
		}
	}
	last := loaded[len(loaded)-1]
	if seen != 1 || last.Domain != "D050.example.com" || last.Error != "boom" {
		t.Fatalf("domain stored %d times, last item = %+v; want the new item once at the end", seen, last)
	}
	if loaded[0].Domain != "d005.example.com" {
		t.Fatalf("oldest item = %s, want the oldest ones dropped", loaded[0].Domain)
	}
}

func TestTUIHistoryMarksEachOutcome(t *testing.T) {
	m := newTestModel()
	m.history = []HistoryItem{
		{Domain: "failed.example.com", Error: "boom", Timestamp: time.Now()},
		{Domain: "blocked.example.com", Result: &QueryResult{Parsed: true, EngelliMi: true}, Timestamp: time.Now()},
		{Domain: "open.example.com", Result: &QueryResult{Parsed: true}, Timestamp: time.Now()},
		{Domain: "unknown.example.com", Result: &QueryResult{}, Timestamp: time.Now()},
	}
	view := m.render()
	for _, want := range []string{"❌ failed.", "🚫 blocked.", "✅ open.", "⚠️ unknown."} {
		if !strings.Contains(view, want) {
			t.Errorf("view does not hold %q:\n%s", want, view)
		}
	}
}

func TestCorruptHistoryFallsBackToBackupAndKeepsIt(t *testing.T) {
	isolate(t)
	const backup = `{"version":"1","items":[{"domain":"kept.example.com"}]}`
	writeFile(t, "history.json", `{"items":[{"domain":`)
	writeFile(t, "history.json.bak", backup)

	var items []HistoryItem
	captureOutput(t, func() { items = loadHistory() })
	if len(items) != 1 || items[0].Domain != "kept.example.com" {
		t.Errorf("loadHistory = %+v, want the item of the backup", items)
	}
	captureOutput(t, func() {
		err := saveHistory(upsertHistory(items, HistoryItem{Domain: "example.com"}))
		if err == nil || !strings.Contains(err.Error(), "yedeklenemedi") {
			t.Errorf("saveHistory error = %v, want the skipped backup reported", err)
		}
	})
	got, err := os.ReadFile("history.json.bak")
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if string(got) != backup {
		t.Errorf("backup = %q, want it unchanged because history.json was corrupt", got)
	}
	if saved := loadHistory(); len(saved) != 2 || saved[0].Domain != "kept.example.com" {
		t.Errorf("saved history = %+v, want the old and the new item", saved)
	}
}

func TestLoadConfigModelTokensAndUserAgent(t *testing.T) {
	tests := []struct {
		name, model, tokens, userAgent string
		want                           Config
	}{
		{"unset", "", "", "", Config{GeminiModel: "gemini-3.5-flash-lite", GeminiMaxTokens: 256, UserAgent: DefaultUserAgent}},
		{"set", "gemini-test", "100", "Test/1.0", Config{GeminiModel: "gemini-test", GeminiMaxTokens: 100, UserAgent: "Test/1.0"}},
		{"tokens are no number", "", "many", "", Config{GeminiModel: "gemini-3.5-flash-lite", GeminiMaxTokens: 256, UserAgent: DefaultUserAgent}},
		{"tokens above the limit", "", "8193", "", Config{GeminiModel: "gemini-3.5-flash-lite", GeminiMaxTokens: 8192, UserAgent: DefaultUserAgent}},
		{"tokens below the limit", "", "-5", "", Config{GeminiModel: "gemini-3.5-flash-lite", GeminiMaxTokens: 1, UserAgent: DefaultUserAgent}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolate(t)
			t.Setenv("GEMINI_MODEL", tt.model)
			t.Setenv("GEMINI_MAX_TOKENS", tt.tokens)
			t.Setenv("USER_AGENT", tt.userAgent)
			tt.want.GeminiAPIKey, tt.want.RateLimitDelay = "test-key", 1
			got, err := loadConfig()
			if err != nil {
				t.Fatal(err)
			}
			if *got != tt.want {
				t.Errorf("config = %+v, want %+v", *got, tt.want)
			}
		})
	}
}

func TestRunReadsEnvFileOfWorkingDirectory(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	useFakeSite(t, site)
	t.Setenv("GEMINI_API_KEY", "")
	if err := os.WriteFile(".env", []byte("GEMINI_API_KEY=key-from-file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCLI(t, "--json", "example.com"); code != ExitSuccess || site.geminiAPIKey != "key-from-file" {
		t.Errorf("exit code = %d with the key %q, want %d with the key of the file:\n%s", code, site.geminiAPIKey, ExitSuccess, stderr)
	}
}

func TestLoadConfigRateLimitDelay(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  int
	}{
		{name: "unset", value: "", want: 500},
		{name: "zero turns the delay off", value: "0", want: 0},
		{name: "in range", value: "250", want: 250},
		{name: "above the maximum", value: "99999", want: 10000},
		{name: "not a number", value: "abc", want: 500},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolate(t)
			t.Setenv("RATE_LIMIT_DELAY", tt.value)
			cfg, err := loadConfig()
			if err != nil {
				t.Fatalf("loadConfig: %v", err)
			}
			if cfg.RateLimitDelay != tt.want {
				t.Fatalf("RateLimitDelay = %d, want %d", cfg.RateLimitDelay, tt.want)
			}
		})
	}
}

func TestResponseBodyCloseErrorsAreReported(t *testing.T) {
	isolate(t)
	site := newFakeSite()
	site.closeErr = errors.New("close failed")
	useFakeSite(t, site)
	if _, err := getSession(t.Context(), testConfig()); !errors.Is(err, site.closeErr) {
		t.Errorf("getSession error = %v, want %v", err, site.closeErr)
	}
	session := &SessionCache{LastUpdate: time.Now()}
	if _, err := getCaptcha(t.Context(), testConfig(), session); !errors.Is(err, site.closeErr) {
		t.Errorf("getCaptcha error = %v, want %v", err, site.closeErr)
	}
	if _, err := sorgulaSite(t.Context(), "example.com", "abcd", session, testConfig()); !errors.Is(err, site.closeErr) {
		t.Errorf("sorgulaSite error = %v, want %v", err, site.closeErr)
	}
	if _, err := solveCaptchaWithGemini(t.Context(), []byte{0xFF, 0xD8}, testConfig()); !errors.Is(err, site.closeErr) {
		t.Errorf("solveCaptchaWithGemini error = %v, want %v", err, site.closeErr)
	}
}

func fixedBody(body string) func(t *testing.T) string {
	return func(*testing.T) string { return body }
}

func geminiBody(text, finishReason string) func(t *testing.T) string {
	return func(t *testing.T) string { return geminiJSON(t, text, finishReason) }
}

func wantRetryAfter(want time.Duration) func(t *testing.T, err error) {
	return func(t *testing.T, err error) {
		t.Helper()
		var got time.Duration
		if rae, ok := errors.AsType[*RetryAfterError](err); ok {
			got = rae.RetryAfter
		}
		if got != want || isPermanentError(err) {
			t.Fatalf("retry delay = %v, permanent = %v; want %v and not permanent (err %q)", got, isPermanentError(err), want, err)
		}
	}
}

func wantPermanent(t *testing.T, err error) {
	t.Helper()
	if !isPermanentError(err) || classifyError(err) != ErrorCodeAPIAuthError {
		t.Fatalf("error %q is not a permanent auth error", err)
	}
}

func wantErrorText(parts ...string) func(t *testing.T, err error) {
	return func(t *testing.T, err error) {
		t.Helper()
		for _, part := range parts {
			if !strings.Contains(err.Error(), part) {
				t.Fatalf("error %q does not contain %q", err, part)
			}
		}
	}
}

func wantPreview(body string) func(t *testing.T, err error) {
	return func(t *testing.T, err error) {
		t.Helper()
		if !strings.Contains(err.Error(), body[:200]+"...") || strings.Contains(err.Error(), body[:201]) {
			t.Fatalf("error %q does not cut the body to 200 characters", err)
		}
	}
}

// ============================================================================
// TUI BEHAVIOR
// ============================================================================

// newTestModel builds a TUI model with the given history without reading
// history.json.
func newTestModel(domains ...string) TUIModel {
	ti := textinput.New()
	ti.Focus()
	m := TUIModel{textInput: ti, state: stateInput, config: testConfig(), tabIndex: -1, height: 24}
	for _, d := range domains {
		m.history = append(m.history, HistoryItem{Domain: d, Timestamp: time.Now()})
	}
	return m
}

// press sends each message to the model in order and returns the final model
// and the last command.
func press(t *testing.T, m TUIModel, msgs ...tea.Msg) (TUIModel, tea.Cmd) {
	t.Helper()
	var cmd tea.Cmd
	for _, msg := range msgs {
		var next tea.Model
		next, cmd = m.Update(msg)
		tm, ok := next.(TUIModel)
		if !ok {
			t.Fatalf("Update returned %T, want TUIModel", next)
		}
		m = tm
	}
	return m, cmd
}

func keyMsg(k rune) tea.KeyPressMsg { return tea.KeyPressMsg{Code: k} }

// letterMsg is the key press of one letter without a modifier.
func letterMsg(letter rune) tea.KeyPressMsg {
	return tea.KeyPressMsg{Code: letter, Text: string(letter)}
}

func TestTUIEscAndCtrlC(t *testing.T) {
	esc, ctrlC := keyMsg(tea.KeyEsc), tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	tests := []struct {
		name     string
		state    TUIState
		key      tea.KeyPressMsg
		wantQuit bool
	}{
		{"esc on input quits", stateInput, esc, true},
		{"ctrl+c on input quits", stateInput, ctrlC, true},
		{"ctrl+c while querying quits", stateQuerying, ctrlC, true},
		{"esc while querying cancels", stateQuerying, esc, false},
		{"esc on result returns", stateResult, esc, false},
		{"esc on error returns", stateError, esc, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newTestModel()
			m.state, m.currentQuery = tt.state, "example.com"
			m.textInput.SetValue("example.com")
			got, cmd := press(t, m, tt.key)
			if got.quitting != tt.wantQuit || cmd == nil {
				t.Fatalf("quitting = %v, cmd nil = %v; want quitting %v and a command", got.quitting, cmd == nil, tt.wantQuit)
			}
			if !tt.wantQuit && (got.state != stateInput || got.currentQuery != "" || got.textInput.Value() != "") {
				t.Fatalf("state %v query %q input %q, want a cleared input screen", got.state, got.currentQuery, got.textInput.Value())
			}
		})
	}
}

func TestTUIEnter(t *testing.T) {
	tests := []struct {
		name      string
		state     TUIState
		input     string
		wantState TUIState
		wantQuery string
		wantCmd   bool
	}{
		{"invalid domain shows error", stateInput, "bad_domain", stateError, "", false},
		{"valid domain starts query", stateInput, " example.com ", stateQuerying, "example.com", true},
		{"empty input stays", stateInput, "", stateInput, "", false},
		{"result returns to input", stateResult, "", stateInput, "", true},
		{"error returns to input", stateError, "", stateInput, "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newTestModel()
			m.state = tt.state
			m.textInput.SetValue(tt.input)
			got, cmd := press(t, m, keyMsg(tea.KeyEnter))
			if got.state != tt.wantState || got.currentQuery != tt.wantQuery || (cmd != nil) != tt.wantCmd {
				t.Fatalf("state %v query %q cmd %v, want %v %q %v", got.state, got.currentQuery, cmd != nil, tt.wantState, tt.wantQuery, tt.wantCmd)
			}
			if tt.wantState == stateError && got.errorMsg == "" {
				t.Fatalf("errorMsg is empty, want the validation error")
			}
		})
	}
}

func TestTUITabCyclesHistoryNewestFirst(t *testing.T) {
	m := newTestModel("a.example.com", "b.example.com", "c.example.com")
	for i, want := range []string{"c.example.com", "b.example.com", "a.example.com", "c.example.com"} {
		m, _ = press(t, m, keyMsg(tea.KeyTab))
		if got := m.textInput.Value(); got != want {
			t.Fatalf("tab %d selected %q, want %q", i+1, got, want)
		}
	}
	m, _ = press(t, m, letterMsg('x'), keyMsg(tea.KeyTab))
	if got := m.textInput.Value(); got != "c.example.com" {
		t.Fatalf("tab after another key selected %q, want the newest item again", got)
	}
}

func TestTUIPasteFillsInputAndEndsTabCycle(t *testing.T) {
	m := newTestModel("a.example.com", "b.example.com")
	m, _ = press(t, m, tea.PasteMsg{Content: "https://example.com/"})
	if got := m.textInput.Value(); got != "https://example.com/" {
		t.Fatalf("input after a paste = %q, want the pasted address", got)
	}
	m, _ = press(t, m, keyMsg(tea.KeyTab), tea.PasteMsg{Content: "x"}, keyMsg(tea.KeyTab))
	if got := m.textInput.Value(); got != "b.example.com" {
		t.Fatalf("tab after a paste selected %q, want the newest item again", got)
	}
}

func TestTUIUsesTheAlternateScreen(t *testing.T) {
	m := newTestModel()
	if !m.View().AltScreen {
		t.Error("the view draws over the normal screen, want the alternate one")
	}
	m.quitting = true
	if !m.View().AltScreen {
		t.Error("the last view leaves text on the normal screen")
	}
}

// Terminals disagree about the width of an emoji that joins several characters,
// and the renderer then cuts the line.
func TestTUIResultHasNoJoinedEmoji(t *testing.T) {
	for _, blocked := range []bool{true, false} {
		m := newTestModel()
		m.state, m.result = stateResult, &QueryResult{Domain: "example.com", Parsed: true, EngelliMi: blocked}
		if strings.Contains(m.render(), "\u200d") {
			t.Errorf("result with blocked = %v holds a joined emoji:\n%s", blocked, m.render())
		}
	}
}

func TestTUIScrollHistory(t *testing.T) {
	var domains []string
	for i := range 30 {
		domains = append(domains, fmt.Sprintf("d%02d.example.com", i))
	}
	m := newTestModel(domains...)
	maxOffset := len(domains) - m.getVisibleHistoryCount()
	for range maxOffset + 5 {
		m, _ = press(t, m, keyMsg(tea.KeyUp))
	}
	if m.historyOffset != maxOffset {
		t.Fatalf("offset after scrolling up = %d, want %d", m.historyOffset, maxOffset)
	}
	for range maxOffset + 5 {
		m, _ = press(t, m, keyMsg(tea.KeyDown))
	}
	if m.historyOffset != 0 {
		t.Fatalf("offset after scrolling down = %d, want 0", m.historyOffset)
	}

	// A taller window lowers the limit, so the offset can be above it.
	m, _ = press(t, m, tea.WindowSizeMsg{Height: 10})
	oldest := len(domains) - m.getVisibleHistoryCount()
	m.historyOffset = oldest
	m, _ = press(t, m, tea.WindowSizeMsg{Height: 50}, keyMsg(tea.KeyDown))
	if m.historyOffset != oldest-1 {
		t.Fatalf("offset after growing and scrolling down = %d, want %d", m.historyOffset, oldest-1)
	}
}

func TestTUITypingDoesNotScrollHistory(t *testing.T) {
	var domains []string
	for i := range 30 {
		domains = append(domains, fmt.Sprintf("d%02d.example.com", i))
	}
	m := newTestModel(domains...)
	m.historyOffset = 5
	for _, letter := range "kkj" {
		m, _ = press(t, m, letterMsg(letter))
	}
	if m.textInput.Value() != "kkj" || m.historyOffset != 5 {
		t.Fatalf("input = %q, offset = %d; want kkj and an unmoved history", m.textInput.Value(), m.historyOffset)
	}
}

func TestTUIQueryMsgIgnoredAfterCancel(t *testing.T) {
	t.Chdir(t.TempDir())
	got, _ := press(t, newTestModel(), QueryMsg{Domain: "example.com", Result: &QueryResult{Domain: "example.com", Parsed: true}})
	if got.state != stateInput || got.result != nil || len(got.history) != 0 {
		t.Fatalf("state %v result %v history %d, want the message ignored", got.state, got.result, len(got.history))
	}
	if items := loadHistory(); len(items) != 0 {
		t.Fatalf("history.json items = %+v, want no file written", items)
	}
}

func TestTUIQueryMsgRecordsError(t *testing.T) {
	t.Chdir(t.TempDir())
	m := newTestModel()
	m.state, m.currentQuery = stateQuerying, "example.com"
	got, _ := press(t, m, QueryMsg{Domain: "example.com", Error: errors.New("boom")})
	if got.state != stateError || got.errorMsg != "boom" || len(got.history) != 1 || got.history[0].Error != "boom" {
		t.Fatalf("state %v error %q history %+v, want an error screen and history entry", got.state, got.errorMsg, got.history)
	}
	assertHistoryFile(t, "example.com")
}

func TestTUIQueryMsgRecordsResult(t *testing.T) {
	t.Chdir(t.TempDir())
	result := &QueryResult{Domain: "example.com", Parsed: true}
	m := newTestModel()
	m.state, m.currentQuery = stateQuerying, "example.com"
	got, _ := press(t, m, QueryMsg{Domain: "example.com", Result: result, Duration: time.Second})
	if got.state != stateResult || got.result != result || len(got.history) != 1 || got.history[0].Result != result {
		t.Fatalf("state %v result %v history %+v, want a result screen and history entry", got.state, got.result, got.history)
	}
	assertHistoryFile(t, "example.com")
}

// finishQuery gives the model the answer to a query for domain.
func finishQuery(t *testing.T, m TUIModel, domain, message string) TUIModel {
	t.Helper()
	m.state, m.currentQuery = stateQuerying, domain
	m, _ = press(t, m, QueryMsg{Domain: domain, Result: &QueryResult{Domain: domain, Parsed: true, Mesaj: &message}, Duration: time.Second})
	return m
}

func TestHistoryFileIsPrivateAndKeepsTheDuration(t *testing.T) {
	isolate(t)
	if err := saveHistory([]HistoryItem{{Domain: "example.com", duration: 1234 * time.Millisecond}}); err != nil {
		t.Fatal(err)
	}
	if items := loadHistory(); len(items) != 1 || items[0].duration != 1234*time.Millisecond {
		t.Errorf("loaded history = %+v, want one item with 1.234s", items)
	}
	info, err := os.Stat(historyFileName)
	if err != nil {
		t.Fatal(err)
	}
	// Windows has no such mode bits
	if mode := info.Mode().Perm(); runtime.GOOS != "windows" && mode != 0600 {
		t.Errorf("mode of the history file = %o, want 600", mode)
	}
}

// The state files lie in the current directory, so somebody else can have
// prepared them. An endless one must not fill the memory.
func TestStateFilesAreReadOnlyUpToALimit(t *testing.T) {
	isolate(t)
	readers := map[string]func(name string) error{
		"history":    func(name string) error { _, _, err := readHistoryFile(name); return err },
		"checkpoint": func(name string) error { _, err := loadBatchProgress(name); return err },
	}
	const large = "large.json"
	if err := os.WriteFile(large, append([]byte("{}"), bytes.Repeat([]byte(" "), 100<<20)...), 0600); err != nil {
		t.Fatal(err)
	}
	// Stop here on a failure, because the next part would take all memory
	for name, read := range readers {
		if err := read(large); err == nil {
			t.Fatalf("%s: a file above 100 MB was read, want an error", name)
		}
	}
	if runtime.GOOS == "windows" {
		return // no endless device file
	}
	if err := os.Symlink("/dev/zero", "endless.json"); err != nil {
		t.Fatal(err)
	}
	for name, read := range readers {
		if err := read("endless.json"); err == nil || !strings.Contains(err.Error(), "normal bir dosya değil") {
			t.Errorf("%s: error = %v, want a refusal of the device", name, err)
		}
	}
}

// serverTransport sends every request to a local plain HTTP server.
type serverTransport struct{ host string }

func (s serverTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	local := req.Clone(req.Context())
	local.URL.Scheme, local.URL.Host = "http", s.host
	return http.DefaultTransport.RoundTrip(local)
}

// newSwitchServer answers every request with a protocol switch and keeps the
// connection open until the test ends.
func newSwitchServer(t *testing.T) *httptest.Server {
	t.Helper()
	done := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
			t.Errorf("write: %v", err)
		}
		<-done
		if err := conn.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}))
	t.Cleanup(func() {
		close(done)
		server.Close()
	})
	return server
}

// After a protocol switch no timeout and no cancellation ends a read.
func TestProtocolSwitchEndsEveryRequest(t *testing.T) {
	isolate(t)
	server := newSwitchServer(t)
	useFakeSite(t, newFakeSite())
	transport := serverTransport{server.Listener.Addr().String()}
	secureClient, insecureClient = &http.Client{Transport: transport}, &http.Client{Transport: transport}
	cfg := testConfig()
	session := &SessionCache{CSRFToken: fakeToken, LastUpdate: time.Now()}

	for name, request := range map[string]func() error{
		"session": func() error { _, err := getSession(t.Context(), cfg); return err },
		"CAPTCHA": func() error { _, err := getCaptcha(t.Context(), cfg, session); return err },
		"Gemini":  func() error { _, err := solveCaptchaWithGemini(t.Context(), []byte(fakePNG), cfg); return err },
		"query":   func() error { _, err := sorgulaSite(t.Context(), "example.com", fakeCode, session, cfg); return err },
	} {
		for _, verboseMode = range []bool{false, true} {
			result := make(chan error, 1)
			go func() { result <- request() }()
			select {
			case err := <-result:
				if err == nil || !strings.Contains(err.Error(), "HTTP 101") {
					t.Errorf("%s: error = %v, want one that names HTTP 101", name, err)
				}
			case <-time.After(time.Second):
				t.Fatalf("%s: no answer within one second", name)
			}
		}
	}
}

// The renderer cuts a line that is wider than the window.
func TestTUIHelpFitsTheWindow(t *testing.T) {
	screens := map[TUIState][]string{
		stateInput:    {"enter: sorgula", "tab: geçmişten seç", "↑↓: kaydır", "esc: çıkış"},
		stateQuerying: {"esc: iptal", "ctrl+c: çıkış"},
		stateResult:   {"enter/esc: yeni sorgu", "ctrl+c: çıkış"},
		stateError:    {"enter/esc: yeni sorgu", "ctrl+c: çıkış"},
	}
	for state, keys := range screens {
		for _, width := range []int{24, 40, 60, 90} {
			m, _ := press(t, newTestModel(), tea.WindowSizeMsg{Width: width, Height: 40})
			m.state = state
			var fitting []string
			for line := range strings.Lines(m.render()) {
				if lipgloss.Width(line) <= width {
					fitting = append(fitting, line)
				}
			}
			for _, key := range keys {
				if !strings.Contains(strings.Join(fitting, ""), key) {
					t.Errorf("state %v, width %d: %q is cut:\n%s", state, width, key, m.render())
				}
			}
		}
	}
}

// The renderer cuts the right border of a box that is wider than the window.
func TestTUIInputBoxFitsTheWindow(t *testing.T) {
	isolate(t)
	for _, text := range []string{"", "example.com", strings.Repeat("a", 60) + ".example.com"} {
		m, _ := press(t, NewTUIModel(testConfig()), tea.PasteMsg{Content: text})
		// The cursor stands inside a long text, not at its end
		for range 20 {
			m, _ = press(t, m, keyMsg(tea.KeyLeft))
		}
		widest := lipgloss.Width(inputStyle.Render(m.textInput.View()))
		// The window becomes narrow and then wide again
		for _, width := range []int{47, 40, 24, 90} {
			m, _ = press(t, m, tea.WindowSizeMsg{Width: width, Height: 40})
			got := lipgloss.Width(inputStyle.Render(m.textInput.View()))
			if want := min(width, widest); got != want {
				t.Errorf("text of %d characters, window %d: box is %d wide, want %d", len(text), width, got, want)
			}
		}
		if m.textInput.Value() != text {
			t.Errorf("text = %q, want %q", m.textInput.Value(), text)
		}
	}
}

// The renderer cuts the lines below the window, which hold the newest queries
// and the key help.
func TestTUIHistoryLeavesRoomForTheHelp(t *testing.T) {
	var domains []string
	for i := range 30 {
		domains = append(domains, fmt.Sprintf("d%d.example.com", i))
	}
	for _, size := range []tea.WindowSizeMsg{{Width: 90, Height: 24}, {Width: 90, Height: 20}, {Width: 40, Height: 24}, {Width: 90, Height: 60}} {
		m, _ := press(t, newTestModel(domains...), size)
		if screen := m.render(); lipgloss.Height(screen) > size.Height || !strings.Contains(screen, "d29.example.com") {
			t.Errorf("%dx%d: screen has %d lines:\n%s", size.Width, size.Height, lipgloss.Height(screen), screen)
		}
		// Both arrows are visible in the middle of the list
		m, _ = press(t, m, keyMsg(tea.KeyUp), keyMsg(tea.KeyUp))
		if screen := m.render(); lipgloss.Height(screen) > size.Height {
			t.Errorf("%dx%d after scrolling: screen has %d lines:\n%s", size.Width, size.Height, lipgloss.Height(screen), screen)
		}
	}
}

// Google names the key in the message for a suspended key.
func TestGeminiErrorHidesTheAPIKey(t *testing.T) {
	const key = "invented-key-0123456789"
	message := "Permission denied: Consumer 'api_key:" + key + "' has been suspended."
	tests := map[string]string{
		"message": `{"error":{"status":"PERMISSION_DENIED","message":"` + message + `"}}`,
		// The preview of a body without a message is cut inside the key
		"cut preview": strings.Repeat("x", 190) + key,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			isolate(t)
			site := newFakeSite()
			site.geminiStatus, site.geminiBody = http.StatusForbidden, body
			useFakeSite(t, site)
			t.Setenv("GEMINI_API_KEY", key)
			code, stdout, stderr := runCLI(t, "--json", "example.com")
			if code != ExitAPIError || strings.Contains(stdout+stderr, key[:8]) {
				t.Errorf("exit code = %d, want %d and no part of the key:\n%s%s", code, ExitAPIError, stdout, stderr)
			}
			if name == "message" && !strings.Contains(stdout, "has been suspended") {
				t.Errorf("the reason is missing:\n%s", stdout)
			}
		})
	}
}

// A placeholder such as KEY is also a part of the names that Google sends.
func TestShortAPIKeyKeepsTheErrorClass(t *testing.T) {
	const body = `{"error":{"status":"INVALID_ARGUMENT","message":"API key not valid.","details":[{"reason":"API_KEY_INVALID"}]}}`
	for _, key := range []string{"KEY", "e"} {
		isolate(t)
		site := newFakeSite()
		site.geminiStatus, site.geminiBody = http.StatusBadRequest, body
		useFakeSite(t, site)
		t.Setenv("GEMINI_API_KEY", key)
		if _, stdout, _ := runCLI(t, "--json", "example.com"); !strings.Contains(stdout, `"API_AUTH_ERROR"`) {
			t.Errorf("key %q: no API_AUTH_ERROR in the output:\n%s", key, stdout)
		}
	}
}

// A field that cuts the text would query another domain or refuse a valid one.
func TestTUIKeepsALongPastedAddress(t *testing.T) {
	longest := strings.Repeat(strings.Repeat("a", 61)+".", 4) + "com"
	for _, address := range []string{
		"https://example.com/" + strings.Repeat("%C3%BC", 60),
		"https://" + longest + "/",
	} {
		isolate(t)
		useFakeSite(t, newFakeSite())
		m, _ := press(t, NewTUIModel(testConfig()), tea.PasteMsg{Content: address})
		if got := m.textInput.Value(); got != address {
			t.Errorf("field holds %d characters, want %d", len(got), len(address))
		}
		if m, _ = press(t, m, keyMsg(tea.KeyEnter)); m.state != stateQuerying {
			t.Errorf("state = %v, want a query:\n%s", m.state, m.render())
		}
	}
}

// history.json comes from the current directory, so somebody else can have
// written it.
func TestHistorySkipsItemsWithoutAValidDomain(t *testing.T) {
	isolate(t)
	const items = `{"items":[
		{"domain":"x\u001b]52;c;ZWNobw==\u0007\u001b[2J","timestamp":"2026-01-01T00:00:00Z"},
		{"domain":"example.org\n","timestamp":"2026-01-01T00:00:00Z"},
		{"domain":"example.com","timestamp":"2026-01-01T00:00:00Z"}]}`
	if err := os.WriteFile(historyFileName, []byte(items), 0600); err != nil {
		t.Fatal(err)
	}
	m := NewTUIModel(testConfig())
	if len(m.history) != 1 || m.history[0].Domain != "example.com" {
		t.Errorf("history = %+v, want only example.com", m.history)
	}
	if strings.Contains(m.render(), "]52;") {
		t.Errorf("screen holds the control sequence:\n%q", m.render())
	}
	// A merge before a save reads the file again
	if merged := mergeHistory(nil); len(merged) != 1 {
		t.Errorf("merged history = %+v, want only example.com", merged)
	}
}

func TestTUIKeepsHistoryOfAnotherInstance(t *testing.T) {
	t.Chdir(t.TempDir())
	first, second := newTestModel(), newTestModel()
	first = finishQuery(t, first, "a.example.com", "old")
	second = finishQuery(t, second, "b.example.com", "b")
	finishQuery(t, second, "A.example.com", "new")
	first = finishQuery(t, first, "c.example.com", "c")

	for name, items := range map[string][]HistoryItem{"file": loadHistory(), "screen": first.history} {
		var got []string
		for _, item := range items {
			got = append(got, fmt.Sprintf("%s=%s/%s", item.Domain, deref(item.Result.Mesaj), item.duration))
		}
		want := "b.example.com=b/1s A.example.com=new/1s c.example.com=c/1s"
		if strings.Join(got, " ") != want {
			t.Errorf("history of the %s = %v, want %s", name, got, want)
		}
	}
}

func TestTUIIgnoresResultOfCancelledQuery(t *testing.T) {
	isolate(t)
	useFakeSite(t, newFakeSite())
	m := newTestModel()
	m.textInput.SetValue("old.example.com")
	m, oldQuery := press(t, m, keyMsg(tea.KeyEnter))
	m, _ = press(t, m, keyMsg(tea.KeyEsc))
	m.textInput.SetValue("new.example.com")
	m, _ = press(t, m, keyMsg(tea.KeyEnter))

	got, _ := press(t, m, oldQuery())
	if got.state != stateQuerying || got.currentQuery != "new.example.com" || got.result != nil || len(got.history) != 0 {
		t.Fatalf("state %v query %q result %v history %+v, want the old result ignored", got.state, got.currentQuery, got.result, got.history)
	}
	if items := loadHistory(); len(items) != 0 {
		t.Fatalf("history.json items = %+v, want no file written", items)
	}
}

func assertHistoryFile(t *testing.T, wantDomain string) {
	t.Helper()
	items := loadHistory()
	if len(items) == 0 || items[len(items)-1].Domain != wantDomain {
		t.Fatalf("history.json items = %+v, want the last one for %s", items, wantDomain)
	}
}

func TestTUIIgnoresOldAnswerForSameDomain(t *testing.T) {
	isolate(t)
	useFakeSite(t, newFakeSite())
	m := newTestModel()
	m.textInput.SetValue("example.com")
	m, cmd := press(t, m, keyMsg(tea.KeyEnter))
	oldAnswer := cmd()

	m, _ = press(t, m, keyMsg(tea.KeyEsc))
	m.textInput.SetValue("example.com")
	m, cmd = press(t, m, keyMsg(tea.KeyEnter), oldAnswer)
	if m.state != stateQuerying || m.result != nil || len(m.history) != 0 {
		t.Fatalf("state %v result %v history %+v, want the old answer ignored", m.state, m.result, m.history)
	}
	if cmd != nil {
		t.Fatal("the old answer started a command")
	}
}

// The TUI owns the terminal, so a log line on stdout or stderr damages its
// screen.
func TestRunTUIWritesNothingBesideTheScreen(t *testing.T) {
	isolate(t)
	t.Cleanup(func() { logsDisabled.Store(false) })
	site := newFakeSite()
	keysR, keysW := io.Pipe()
	written := make(chan error, 2)
	sendKeys := func(keys string) {
		_, err := keysW.Write([]byte(keys))
		written <- err
	}
	site.onQuery = func(ctx context.Context, _ string) error {
		go sendKeys("\x03")
		return waitForCancel(ctx)
	}
	useFakeSite(t, site)
	go sendKeys("example.com\r")

	var screen bytes.Buffer
	var runErr error
	stdout, stderr := captureOutput(t, func() {
		runErr = runTUI(testConfig(), tea.WithInput(keysR), tea.WithOutput(&screen))
	})
	if err := errors.Join(runErr, <-written, <-written); err != nil {
		t.Fatalf("run the TUI: %v", err)
	}
	if len(site.queries) != 1 || screen.Len() == 0 {
		t.Fatalf("queries = %v, screen = %q; want one query and a drawn screen", site.queries, screen.String())
	}
	if stdout != "" || stderr != "" {
		t.Fatalf("stdout = %q, stderr = %q; want nothing beside the screen", stdout, stderr)
	}
}

func TestTUIShowsHistorySaveError(t *testing.T) {
	isolate(t)
	if err := os.Mkdir("history.json", 0700); err != nil {
		t.Fatalf("create a directory in place of the file: %v", err)
	}
	m := newTestModel()
	m.state, m.currentQuery = stateQuerying, "example.com"
	var got TUIModel
	_, stderr := captureOutput(t, func() {
		got, _ = press(t, m, QueryMsg{Domain: "example.com", Result: &QueryResult{Domain: "example.com", Parsed: true}})
	})
	if !strings.Contains(got.render(), "geçmiş kaydedilemedi") {
		t.Errorf("view = %q, want the save error", got.render())
	}
	if stderr != "" {
		t.Errorf("stderr = %q, want nothing beside the screen", stderr)
	}
}

func TestTUIViewShowsHistoryWindow(t *testing.T) {
	var domains []string
	for i := range 20 {
		domains = append(domains, fmt.Sprintf("d%02d.example.com", i))
	}
	tests := []struct {
		offset        int
		first, last   int
		before, after int
	}{
		{offset: 0, first: 6, last: 19, before: 5, after: -1},
		{offset: 6, first: 0, last: 13, before: -1, after: 14},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("offset %d", tt.offset), func(t *testing.T) {
			m := newTestModel(domains...)
			m.height = 30 // 14 queries and the 16 other lines
			m.historyOffset = tt.offset
			view := m.render()
			for _, i := range []int{tt.first, tt.last} {
				if !strings.Contains(view, domains[i]) {
					t.Fatalf("view does not show %s:\n%s", domains[i], view)
				}
			}
			for _, i := range []int{tt.before, tt.after} {
				if i >= 0 && strings.Contains(view, domains[i]) {
					t.Fatalf("view shows %s outside the window:\n%s", domains[i], view)
				}
			}
		})
	}
}

func TestTUIViewPerState(t *testing.T) {
	tests := []struct {
		name  string
		setup func(m *TUIModel)
		want  string
	}{
		{"querying", func(m *TUIModel) { m.state, m.currentQuery = stateQuerying, "query.example.com" }, "query.example.com"},
		{"error", func(m *TUIModel) { m.state, m.errorMsg = stateError, "boom-123" }, "boom-123"},
		{"result", func(m *TUIModel) {
			m.state, m.result = stateResult, &QueryResult{Domain: "result.example.com", Parsed: true}
		}, "result.example.com"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newTestModel()
			tt.setup(&m)
			if view := m.render(); !strings.Contains(view, tt.want) {
				t.Fatalf("view does not contain %q:\n%s", tt.want, view)
			}
		})
	}
}

// colorCode matches the escape sequences of the styles.
var colorCode = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// The terminal renderer cuts every line that is wider than the window.
func TestTUIWrapsLongTexts(t *testing.T) {
	const longText = "You exceeded your current quota, please check your plan and billing details. " +
		"https://example.com/a-path-without-any-space-that-is-longer-than-the-window-of-the-terminal/end"
	setups := map[string]func(m *TUIModel){
		"error": func(m *TUIModel) { m.state, m.errorMsg = stateError, longText },
		"result": func(m *TUIModel) {
			text := longText
			m.state, m.result = stateResult, &QueryResult{Domain: "example.com", Parsed: true, Mesaj: &text}
		},
		"notice": func(m *TUIModel) {
			m.state, m.result, m.notice = stateResult, &QueryResult{Domain: "example.com", Parsed: true}, longText
		},
	}
	plain := func(s string) string {
		s = colorCode.ReplaceAllString(s, "")
		return strings.Join(strings.Fields(strings.ReplaceAll(s, "│", " ")), "")
	}

	for name, setup := range setups {
		for _, width := range []int{40, 80} {
			t.Run(fmt.Sprintf("%s in %d columns", name, width), func(t *testing.T) {
				m := newTestModel()
				setup(&m)
				m, _ = press(t, m, tea.WindowSizeMsg{Width: width, Height: 40})
				view := m.render()
				if !strings.Contains(plain(view), plain(longText)) {
					t.Errorf("view does not hold the whole text:\n%s", view)
				}
				text, _, _ := strings.Cut(view, " enter/esc:")
				if got := lipgloss.Width(text); got > width {
					t.Errorf("widest line = %d columns, want at most %d:\n%s", got, width, view)
				}
			})
		}
	}
}

func TestTUIQueryDomain(t *testing.T) {
	isolate(t)

	t.Run("success", func(t *testing.T) {
		site := newFakeSite()
		useFakeSite(t, site)
		msg, ok := newTestModel().queryDomain(t.Context(), "example.com")().(QueryMsg)
		if !ok || msg.Error != nil || msg.Domain != "example.com" || msg.Result == nil || msg.Result.Domain != "example.com" {
			t.Fatalf("queryDomain message = %+v, want a result for example.com", msg)
		}
	})

	t.Run("auth error is not retried", func(t *testing.T) {
		site := newFakeSite()
		site.geminiStatus, site.geminiBody = http.StatusUnauthorized, geminiAuthBody
		useFakeSite(t, site)
		msg, ok := newTestModel().queryDomain(t.Context(), "example.com")().(QueryMsg)
		if !ok || msg.Error == nil || site.geminiCalls != 1 {
			t.Fatalf("message %+v after %d Gemini calls, want an error after 1 call", msg, site.geminiCalls)
		}
	})
}
