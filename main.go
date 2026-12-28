/**
 * Güvenli İnternet Hizmeti (GİH) Query Tool
 * ==================================================
 * Queries domain blocking status on Turkey's Safe Internet Service.
 * Uses Gemini API for automatic CAPTCHA solving.
 *
 * Source: https://www.guvenlinet.org.tr/sorgula
 *
 * Usage:
 *   gih-sorgu <domain>                  Single domain query
 *   gih-sorgu --liste sites.txt         Query from file
 *   gih-sorgu --json <domain>           JSON output
 */

package main

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"golang.org/x/net/http/httpproxy"
	"golang.org/x/net/idna"
)

// ============================================================================
// CONSTANTS
// ============================================================================

// Build info (set via ldflags at build time)
var (
	Version     = "dev"
	BuildCommit = "local"
	BuildTime   = "unknown"
)

// Exit codes
const (
	ExitSuccess      = 0
	ExitGeneralError = 1
	ExitInvalidArgs  = 2
	ExitConfigError  = 3
	ExitNetworkError = 4
	ExitAPIError     = 5
	ExitInterrupted  = 130 // 128 + SIGINT, the shell convention
)

// Error codes for machine-readable JSON error output
const (
	ErrorCodeInvalidArgs       = "INVALID_ARGUMENTS"
	ErrorCodeConfigError       = "CONFIG_ERROR"
	ErrorCodeNetworkError      = "NETWORK_ERROR"
	ErrorCodeAPIError          = "API_ERROR"
	ErrorCodeAPIAuthError      = "API_AUTH_ERROR"
	ErrorCodeCaptchaSolveError = "CAPTCHA_SOLVE_ERROR"
	ErrorCodeGeneralError      = "GENERAL_ERROR"
	ErrorCodeInterrupted       = "INTERRUPTED"
	ErrorCodeBatchStopped      = "BATCH_STOPPED"
)

// Default values
const (
	DefaultGeminiModel    = "gemini-3.5-flash-lite"
	DefaultMaxTokens      = 256
	DefaultUserAgent      = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0"
	DefaultRateLimitDelay = 500
	DefaultTimeout        = 30 * time.Second

	MaxRetries   = 3
	RetryDelay   = 1 * time.Second
	MaxTokensCap = 8192
	MaxRateLimit = 10000

	MaxHTMLBodySize   = 10 * 1024 * 1024
	MaxMessageLength  = 1000 // characters; the real messages are a few sentences
	SessionTTL        = 5 * time.Minute
	MaxGeminiBodySize = 1 * 1024 * 1024
	MaxCaptchaSize    = 500 * 1024
	MaxStateFileSize  = 100 * 1024 * 1024 // a checkpoint grows with the domain list

	MaxRetryDelay = 30 * time.Second

	BaseURL     = "https://www.guvenlinet.org.tr"
	QueryPath   = "/sorgula" // GET returns the query form, POST the result
	CaptchaPath = "/captcha/captcha.php"

	GeminiPrompt = `Read the CAPTCHA text. Reply with ONLY the characters (letters and numbers), preserving uppercase and lowercase exactly as shown. The CAPTCHA is usually 6 characters.`
)

// ============================================================================
// TYPES
// ============================================================================

// Config holds all configuration values
type Config struct {
	GeminiAPIKey    string
	GeminiModel     string
	GeminiMaxTokens int
	UserAgent       string
	RateLimitDelay  int
}

// SessionCache holds the cookies and the form token of a session with a
// timestamp for TTL tracking. The site keeps one token for the whole session.
type SessionCache struct {
	Cookies    map[string]*http.Cookie
	CSRFToken  string
	LastUpdate time.Time
}

// QueryResult holds the result of a domain query
type QueryResult struct {
	Domain       string  `json:"domain"`
	AileProfili  string  `json:"aileProfili"`
	CocukProfili string  `json:"cocukProfili"`
	EngelliMi    bool    `json:"engelliMi"`
	Incelenmemis bool    `json:"incelenmemis"` // closed only because nobody reviewed the domain yet
	Parsed       bool    `json:"parsed"`
	Mesaj        *string `json:"mesaj,omitempty"`
	EngelTarihi  *string `json:"engelTarihi,omitempty"`
}

// CaptchaResult holds CAPTCHA download result
type CaptchaResult struct {
	Session     *SessionCache
	ImageBuffer []byte
}

// CLIArgs holds parsed command line arguments
type CLIArgs struct {
	Domains     []string
	ListFile    string
	JSONOutput  bool
	Resume      bool
	Verbose     bool
	ShowHelp    bool
	ShowVersion bool
	Error       string
}

// BatchProgress holds checkpoint data for batch resume
type BatchProgress struct {
	Domains []string       `json:"domains"`
	Results []*QueryResult `json:"results"`
	Updated time.Time      `json:"updated"`
}

// Gemini API types
type GeminiRequest struct {
	Contents         []GeminiContent        `json:"contents"`
	GenerationConfig GeminiGenerationConfig `json:"generationConfig"`
}

type GeminiContent struct {
	Parts []GeminiPart `json:"parts"`
}

type GeminiPart struct {
	Text       string            `json:"text,omitempty"`
	InlineData *GeminiInlineData `json:"inline_data,omitempty"`
}

type GeminiInlineData struct {
	MimeType string `json:"mime_type"`
	Data     string `json:"data"`
}

type GeminiGenerationConfig struct {
	Temperature     float64 `json:"temperature"`
	MaxOutputTokens int     `json:"maxOutputTokens"`
}

type GeminiResponse struct {
	Candidates     []GeminiCandidate     `json:"candidates"`
	PromptFeedback *GeminiPromptFeedback `json:"promptFeedback,omitempty"`
}

type GeminiCandidate struct {
	Content      GeminiContent `json:"content"`
	FinishReason string        `json:"finishReason"`
}

type GeminiPromptFeedback struct {
	BlockReason string `json:"blockReason,omitempty"`
}

type GeminiError struct {
	Error struct {
		Code    int               `json:"code"`
		Message string            `json:"message"`
		Status  string            `json:"status"`
		Details []json.RawMessage `json:"details"`
	} `json:"error"`
}

// hasReason reports whether an entry of the error details names the reason.
// Gemini answers an invalid API key with HTTP 400 and this reason.
func (e *GeminiError) hasReason(reason string) bool {
	for _, raw := range e.Error.Details {
		var info struct {
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(raw, &info); err == nil && info.Reason == reason {
			return true
		}
	}
	return false
}

// retryDelay returns the delay of the RetryInfo entry in the error details, such
// as "20s", or 0 when there is no usable one.
func (e *GeminiError) retryDelay() time.Duration {
	for _, raw := range e.Error.Details {
		var info struct {
			RetryDelay string `json:"retryDelay"`
		}
		if err := json.Unmarshal(raw, &info); err != nil {
			continue
		}
		if delay, err := time.ParseDuration(info.RetryDelay); err == nil && delay > 0 {
			return delay
		}
	}
	return 0
}

// GeminiStageError marks a failure of the CAPTCHA solving stage, whatever its
// cause, so the exit code and the error code do not depend on the error text.
type GeminiStageError struct{ Inner error }

func (e *GeminiStageError) Error() string { return cleanText(e.Inner.Error()) }
func (e *GeminiStageError) Unwrap() error { return e.Inner }

// Gemini errors that another attempt cannot fix: a refused API key, and every
// other client error, such as an unknown model.
var (
	errGeminiAuth    = errors.New("Gemini API yetkilendirme hatası") //nolint:staticcheck // ST1005: starts with proper noun "Gemini"
	errGeminiRequest = errors.New("Gemini API hatası")               //nolint:staticcheck // ST1005: starts with proper noun "Gemini"
)

// RetryAfterError wraps an error with a server-indicated retry delay.
type RetryAfterError struct {
	Inner      error
	RetryAfter time.Duration
}

func (e *RetryAfterError) Error() string { return e.Inner.Error() }
func (e *RetryAfterError) Unwrap() error { return e.Inner }

// JSON output types
type JSONOutput struct {
	Timestamp              string  `json:"timestamp"`
	Status                 bool    `json:"status"`
	QueryDuration          *int64  `json:"queryDuration,omitempty"`
	QueryDurationFormatted *string `json:"queryDurationFormatted,omitempty"`
	Domain                 string  `json:"domain"`
	AileProfili            string  `json:"aileProfili"`
	CocukProfili           string  `json:"cocukProfili"`
	EngelliMi              bool    `json:"engelliMi"`
	Incelenmemis           bool    `json:"incelenmemis"`
	Parsed                 bool    `json:"parsed"`
	Mesaj                  *string `json:"mesaj,omitempty"`
	EngelTarihi            *string `json:"engelTarihi,omitempty"`
}

type JSONErrorOutput struct {
	Timestamp              string  `json:"timestamp"`
	Status                 bool    `json:"status"`
	QueryDuration          *int64  `json:"queryDuration,omitempty"` // only after a query
	QueryDurationFormatted *string `json:"queryDurationFormatted,omitempty"`
	Domain                 *string `json:"domain,omitempty"`
	Error                  string  `json:"error"`
	ErrorCode              string  `json:"errorCode,omitempty"`
}

// ============================================================================
// GLOBAL STATE
// ============================================================================

var (
	// jsonOutputMode selects machine-readable JSON output for query results.
	jsonOutputMode bool

	// logsToStderr routes diagnostic log() / logln() output to stderr instead
	// of stdout. Enabled in JSON mode (keep stdout clean for JSON).
	logsToStderr bool

	// logsDisabled drops log() / logln() output. The TUI sets it, because any
	// line beside the Bubbletea output damages the screen.
	logsDisabled atomic.Bool

	// verboseMode turns the verbose() lines on (--verbose).
	verboseMode bool

	// HTTP clients
	secureClient   *http.Client
	insecureClient *http.Client

	// Regex patterns for HTML parsing
	csrfTokenRegex   = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	formErrorRegex   = regexp.MustCompile(`<div class="alert alert-danger" role="alert"><ul[^>]*><li>([^<]+)</li>`)
	profileRegex     = regexp.MustCompile(`<span[^>]*>([^<]*)(Erişilebilir|Erişilemez)\s*</span>`)
	mesajRegex       = regexp.MustCompile(`<div class="alert[^"]*"[^>]*>([^<]+)</div>`)
	engelTarihiRegex = regexp.MustCompile(`görüntülenememektedir\.\s*\((\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\)`)
)

// ============================================================================
// TUI STYLES
// ============================================================================

var (
	// Colors
	primaryColor   = lipgloss.Color("#FF6B6B")
	secondaryColor = lipgloss.Color("#4ECDC4")
	successColor   = lipgloss.Color("#2ECC71")
	errorColor     = lipgloss.Color("#E74C3C")
	warningColor   = lipgloss.Color("#F39C12")
	mutedColor     = lipgloss.Color("#7F8C8D")

	// Styles
	titleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#FFFFFF")).
			Background(primaryColor).
			Padding(0, 2)

	subtitleStyle = lipgloss.NewStyle().
			Foreground(secondaryColor)

	inputStyle = lipgloss.NewStyle().
			BorderStyle(lipgloss.RoundedBorder()).
			BorderForeground(secondaryColor).
			Padding(0, 1).
			MarginLeft(1)

	resultBoxStyle = lipgloss.NewStyle().
			BorderStyle(lipgloss.RoundedBorder()).
			BorderForeground(mutedColor).
			Padding(1, 2).
			MarginTop(1)

	blockedStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(errorColor)

	accessibleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(successColor)

	statusStyle = lipgloss.NewStyle().
			Foreground(warningColor).
			Italic(true)

	errorMsgStyle = lipgloss.NewStyle().
			Foreground(errorColor).
			Bold(true)
)

// ============================================================================
// TUI MODEL
// ============================================================================

// TUIState represents the current state of the TUI
type TUIState int

const (
	stateInput TUIState = iota
	stateQuerying
	stateResult
	stateError
)

// HistoryItem represents a queried domain result
type HistoryItem struct {
	Domain     string       `json:"domain"`
	Result     *QueryResult `json:"result,omitempty"`
	DurationMs int64        `json:"durationMs"`
	Error      string       `json:"error,omitempty"`
	Timestamp  time.Time    `json:"timestamp"`
	duration   time.Duration
}

// HistoryFile represents the history.json structure
type HistoryFile struct {
	Version string        `json:"version"`
	Updated time.Time     `json:"updated"`
	Items   []HistoryItem `json:"items"`
}

const historyFileName = "history.json"
const maxHistoryItems = 100

// loadHistory loads history from history.json, or from its backup when the file
// is missing, unreadable or corrupt.
func loadHistory() []HistoryItem {
	hf, _, err := readHistoryFile(historyFileName)
	if err != nil {
		backup, _, backupErr := readHistoryFile(historyFileName + ".bak")
		if backupErr != nil {
			if !errors.Is(err, os.ErrNotExist) {
				fmt.Fprintf(os.Stderr, "⚠️ Geçmiş yüklenemedi: %s\n", err)
			}
			return []HistoryItem{}
		}
		fmt.Fprintf(os.Stderr, "⚠️ history.json yüklenemedi, backup kullanılıyor\n")
		hf = backup
	}
	return hf.Items
}

// mergeHistory adds the items of the history file to items, because another
// instance can have saved since the last read. The newest item of a domain
// wins. saveHistory reads the file again and reports a read error.
func mergeHistory(items []HistoryItem) []HistoryItem {
	hf, _, err := readHistoryFile(historyFileName)
	if err != nil {
		return items
	}
	all := slices.Concat(hf.Items, items)
	slices.SortStableFunc(all, func(a, b HistoryItem) int { return a.Timestamp.Compare(b.Timestamp) })
	var merged []HistoryItem
	for _, item := range all {
		merged = upsertHistory(merged, item)
	}
	return merged
}

// readStateFile reads a history or checkpoint file. The file can come from
// somebody else, so it accepts only a regular file up to MaxStateFileSize.
func readStateFile(filename string) (data []byte, err error) {
	info, err := os.Stat(filename)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s normal bir dosya değil", filename)
	}
	file, err := os.Open(filename) // #nosec G304 -- user-supplied checkpoint path is expected CLI input
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	data, err = io.ReadAll(io.LimitReader(file, MaxStateFileSize+1))
	if err == nil && len(data) > MaxStateFileSize {
		return nil, fmt.Errorf("%s çok büyük (en fazla %d MB)", filename, MaxStateFileSize>>20)
	}
	return data, err
}

// readHistoryFile reads and decodes a history file. It also returns the raw
// content.
func readHistoryFile(filename string) (hf HistoryFile, data []byte, err error) {
	data, err = readStateFile(filename)
	if err != nil {
		return hf, nil, err
	}
	if err := json.Unmarshal(data, &hf); err != nil {
		return hf, nil, fmt.Errorf("%s bozuk: %w", filename, err)
	}
	// The file can come from somebody else, and the TUI shows the domains
	hf.Items = slices.DeleteFunc(hf.Items, func(item HistoryItem) bool {
		return validateDomain(item.Domain) != nil || strings.TrimSpace(item.Domain) != item.Domain
	})
	// Convert DurationMs back to duration
	for i := range hf.Items {
		hf.Items[i].duration = time.Duration(hf.Items[i].DurationMs) * time.Millisecond
	}
	return hf, data, nil
}

// saveHistory saves history to history.json
func saveHistory(items []HistoryItem) error {
	// Limit history size
	if len(items) > maxHistoryItems {
		items = items[len(items)-maxHistoryItems:]
	}

	// Convert duration to DurationMs for JSON
	for i := range items {
		items[i].DurationMs = items[i].duration.Milliseconds()
	}

	hf := HistoryFile{
		Version: Version,
		Updated: time.Now(),
		Items:   items,
	}

	data, err := json.MarshalIndent(hf, "", "  ")
	if err != nil {
		return err
	}

	// A failed backup does not stop the save
	backupErr := backupHistory()
	if backupErr != nil {
		backupErr = fmt.Errorf("geçmiş yedeklenemedi: %w", backupErr)
	}
	if err := writeFileAtomic(historyFileName, data); err != nil {
		return errors.Join(fmt.Errorf("geçmiş kaydedilemedi: %w", err), backupErr)
	}
	return backupErr
}

// backupHistory copies an existing history.json to history.json.bak. A corrupt
// file is an error, so it never replaces a healthy backup.
func backupHistory() error {
	_, data, err := readHistoryFile(historyFileName)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return writeFileAtomic(historyFileName+".bak", data)
}

// writeFileAtomic writes data to a synced temp file and renames it over
// filename, so a failed write leaves the old content in place. The temp file is
// always a new one with a random name (mode 0600), because the directory can
// hold a link that somebody else prepared.
func writeFileAtomic(filename string, data []byte) (err error) {
	file, err := os.CreateTemp(filepath.Dir(filename), filepath.Base(filename)+".*.tmp")
	if err != nil {
		return err
	}
	tmpFile := file.Name()
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(tmpFile))
		}
	}()

	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return err
	}
	return os.Rename(tmpFile, filename)
}

// loadBatchProgress reads the checkpoint file for batch resume
func loadBatchProgress(filename string) (*BatchProgress, error) {
	data, err := readStateFile(filename)
	if err != nil {
		return nil, err
	}
	var bp BatchProgress
	if err := json.Unmarshal(data, &bp); err != nil {
		return nil, err
	}
	return &bp, nil
}

// saveBatchProgress writes checkpoint data atomically
func saveBatchProgress(filename string, bp *BatchProgress) error {
	bp.Updated = time.Now()
	data, err := json.MarshalIndent(bp, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filename, data)
}

// progressFileName derives a checkpoint filename from the list file name
func progressFileName(listFile string) string {
	if listFile == "" {
		return "gih-sorgu-progress.json"
	}
	return listFile + ".progress.json"
}

// translateNetworkError classifies common network errors and returns a user-friendly Turkish message.
func translateNetworkError(err error) string {
	if err == nil {
		return ""
	}

	// net/http marks a failed connection to the proxy with this operation
	if opErr, ok := errors.AsType[*net.OpError](err); ok && opErr.Op == "proxyconnect" {
		return "proxy sunucusuna bağlanılamadı, proxy adresini kontrol edin"
	}

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "istek zaman aşımına uğradı, daha sonra tekrar deneyin"
	}

	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return "sunucuya ulaşılamıyor, internet bağlantınızı kontrol edin"
	}
	for _, message := range networkMessages {
		if slices.ContainsFunc(message.causes, func(cause error) bool { return errors.Is(err, cause) }) {
			return message.text
		}
	}
	return cleanText(err.Error()) // it can quote the answer of a proxy
}

// networkMessages holds the text for each known cause of a network error. The
// numbers are the socket errors of Windows, which package syscall names only in
// part. No other system uses them.
var networkMessages = []struct {
	text   string
	causes []error
}{
	{"sunucu bağlantıyı reddetti, daha sonra tekrar deneyin", []error{
		syscall.ECONNREFUSED,
		syscall.Errno(10061), // WSAECONNREFUSED
	}},
	{"bağlantı sıfırlandı, daha sonra tekrar deneyin", []error{
		syscall.ECONNRESET, syscall.ECONNABORTED, syscall.EPIPE,
		syscall.Errno(10053), // WSAECONNABORTED
		syscall.Errno(10054), // WSAECONNRESET
	}},
	{"ağa ulaşılamıyor, internet bağlantınızı kontrol edin", []error{
		syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.ENETDOWN,
		syscall.Errno(10050), // WSAENETDOWN
		syscall.Errno(10051), // WSAENETUNREACH
		syscall.Errno(10065), // WSAEHOSTUNREACH
	}},
	{"sunucu bağlantıyı erken kapattı, daha sonra tekrar deneyin", []error{io.EOF, io.ErrUnexpectedEOF}},
}

// bodyReadError is a failure while an answer was read. It shows the Turkish text
// and keeps the cause, so drainAndClose does not report the same error again.
type bodyReadError struct {
	stage string
	cause error
}

func (e *bodyReadError) Error() string { return e.stage + ": " + translateNetworkError(e.cause) }
func (e *bodyReadError) Unwrap() error { return e.cause }

// calculateRetryDelay returns exponential backoff with jitter for retry attempts.
func calculateRetryDelay(retry int) time.Duration {
	backoff := RetryDelay * time.Duration(1<<uint(retry))
	backoff = min(backoff, MaxRetryDelay)
	jitter := time.Duration(rand.Int63n(int64(backoff) / 5)) // #nosec G404 -- retry backoff jitter, not security-sensitive
	return backoff + jitter
}

// isPermanentError reports whether another attempt cannot fix the error.
func isPermanentError(err error) bool {
	return errors.Is(err, errGeminiAuth) || errors.Is(err, errGeminiRequest)
}

// isGeminiError reports whether the CAPTCHA solving stage failed.
func isGeminiError(err error) bool {
	_, ok := errors.AsType[*GeminiStageError](err)
	return ok
}

// geminiRetryDelay returns the wait after a failed Gemini call, preferring the
// delay the server asked for.
func geminiRetryDelay(err error, retry int) time.Duration {
	if rae, ok := errors.AsType[*RetryAfterError](err); ok {
		return rae.RetryAfter
	}
	return calculateRetryDelay(retry)
}

// attemptFailure describes a failed query attempt and how to go on after it.
type attemptFailure struct {
	err       error
	permanent bool          // stop without another attempt
	delay     time.Duration // wait before the next attempt
	retryLog  string        // logged before the wait when not empty
}

// waitFor waits for the delay. It returns the context error at once when ctx is
// cancelled.
func waitFor(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}

// queryWithRetries runs attempt up to MaxRetries times and returns the HTML of
// the first success, or the error of the last attempt. A cancelled ctx ends it
// at once with the context error.
func queryWithRetries(ctx context.Context, attempt func(ctx context.Context, retry int) (string, *attemptFailure)) (string, error) {
	var lastErr error
	for retry := range MaxRetries {
		html, failure := attempt(ctx, retry)
		if failure == nil {
			return html, nil
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		lastErr = failure.err
		verbose(levelWarn, "deneme %d/%d başarısız: %s", retry+1, MaxRetries, failure.err)
		if failure.permanent || retry == MaxRetries-1 {
			break
		}
		if failure.retryLog != "" {
			logln(failure.retryLog)
		}
		if err := waitFor(ctx, failure.delay); err != nil {
			return "", err
		}
	}
	return "", lastErr
}

// upsertHistory adds or updates a domain in history (unique by domain, moves to end on update)
func upsertHistory(items []HistoryItem, newItem HistoryItem) []HistoryItem {
	// Find existing domain (case-insensitive)
	for i, item := range items {
		if strings.EqualFold(item.Domain, newItem.Domain) {
			// Remove existing item
			items = append(items[:i], items[i+1:]...)
			break
		}
	}
	// Append new item at the end
	return append(items, newItem)
}

// TUIModel is the Bubbletea model for the TUI
type TUIModel struct {
	textInput     textinput.Model
	state         TUIState
	config        *Config
	currentQuery  string
	queryID       int                // number of the last started query
	cancelQuery   context.CancelFunc // stops the running query; nil before the first one
	result        *QueryResult
	duration      time.Duration
	errorMsg      string
	notice        string // problem beside the query result, such as a failed history save
	history       []HistoryItem
	historyOffset int // Scroll offset for history view
	tabIndex      int // Current tab cycle index (-1 = not cycling)
	width         int // 0 until the terminal reports its size
	height        int
	quitting      bool
}

// QueryMsg is sent when a query completes. Domain names the query it answers,
// so a result that arrives after the query was cancelled can be dropped.
type QueryMsg struct {
	ID       int // queryID of the query that this message answers
	Domain   string
	Result   *QueryResult
	Duration time.Duration
	Error    error
}

// NewTUIModel creates a new TUI model
func NewTUIModel(cfg *Config) TUIModel {
	ti := textinput.New()
	ti.Placeholder = "örn: discord.com"
	ti.Focus()
	ti.CharLimit = 8192 // a pasted address is longer than a domain
	ti.SetWidth(maxInputWidth)
	styles := ti.Styles()
	for _, state := range []*textinput.StyleState{&styles.Focused, &styles.Blurred} {
		state.Prompt = lipgloss.NewStyle().Foreground(secondaryColor)
		state.Text = lipgloss.NewStyle().Foreground(lipgloss.Color("#FFFFFF"))
	}
	ti.SetStyles(styles)

	// Load existing history
	history := loadHistory()

	return TUIModel{
		textInput:     ti,
		state:         stateInput,
		config:        cfg,
		history:       history,
		historyOffset: 0,
		tabIndex:      -1,
		height:        24,
	}
}

// maxInputWidth is the width of the domain field where the window has room.
const maxInputWidth = 40

// fitTextInput makes the domain field narrow enough for its box to fit the
// window.
func (m *TUIModel) fitTextInput() {
	// The box also holds the prompt and one column for the cursor
	other := inputStyle.GetHorizontalFrameSize() + lipgloss.Width(m.textInput.Prompt) + 1
	m.textInput.SetWidth(clamp(m.width-other, 1, maxInputWidth))
	// SetWidth keeps the visible part of the text. A cursor move selects it again.
	position := m.textInput.Position()
	m.textInput.CursorStart()
	m.textInput.SetCursor(position)
}

// getVisibleHistoryCount returns how many history items to show
func (m TUIModel) getVisibleHistoryCount() int {
	// Lines of the input screen besides the queries and the help: title and
	// subtitle 5, input 4, history header 2, both arrows 2, blank lines 2
	const otherLines = 15
	available := m.height - otherLines - lipgloss.Height(m.renderInputHelp())
	return min(clamp(available, 1, 15), len(m.history))
}

// Init implements tea.Model
func (m TUIModel) Init() tea.Cmd {
	return textinput.Blink
}

// Update implements tea.Model
func (m TUIModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		next, cmd, handled := m.handleKey(msg.String())
		if handled {
			return next, cmd
		}
		m = next

	case tea.PasteMsg:
		// Pasted text ends the tab cycle like a typed key
		m.tabIndex = -1

	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.fitTextInput()

	case QueryMsg:
		return m.handleQueryMsg(msg), nil
	}

	// Update text input
	var cmd tea.Cmd
	if m.state == stateInput {
		m.textInput, cmd = m.textInput.Update(msg)
	}

	return m, cmd
}

// handleKey applies a key press. A key that is not handled also goes to the
// text input. No letter is a command, because every letter belongs to the
// domain.
func (m TUIModel) handleKey(key string) (next TUIModel, cmd tea.Cmd, handled bool) {
	// Reset tab cycle on any key except tab itself
	if key != "tab" {
		m.tabIndex = -1
	}

	switch key {
	case "esc":
		next, cmd = m.handleEsc()
		return next, cmd, true
	case "ctrl+c":
		m.stopQuery()
		m.quitting = true
		return m, tea.Quit, true
	case "enter":
		return m.handleEnter()
	case "tab":
		return m.selectNextHistory(), nil, false
	case "up":
		return m.scrollHistory(1), nil, false
	case "down":
		return m.scrollHistory(-1), nil, false
	}
	return m, nil, false
}

// scrollHistory moves the history window by step: 1 shows older items, -1
// newer ones. The offset can be above the limit after the window grew, so the
// limit holds only for a step to older items.
func (m TUIModel) scrollHistory(step int) TUIModel {
	offset := m.historyOffset + step
	if m.state != stateInput || offset < 0 {
		return m
	}
	if step > 0 && offset > len(m.history)-m.getVisibleHistoryCount() {
		return m
	}
	m.historyOffset = offset
	return m
}

// handleEsc quits from the input screen. On every other screen it goes back to
// the input and cancels a query in progress.
func (m TUIModel) handleEsc() (TUIModel, tea.Cmd) {
	if m.state == stateInput {
		m.quitting = true
		return m, tea.Quit
	}
	m.stopQuery()
	m.currentQuery = ""
	return m.showInput()
}

// stopQuery cancels the requests of the last query.
func (m TUIModel) stopQuery() {
	if m.cancelQuery != nil {
		m.cancelQuery()
	}
}

// handleEnter starts a query from the input screen and leaves the result and
// error screens.
func (m TUIModel) handleEnter() (next TUIModel, cmd tea.Cmd, handled bool) {
	switch {
	case m.state == stateInput && m.textInput.Value() != "":
		next, cmd = m.startQuery(strings.TrimSpace(m.textInput.Value()))
		return next, cmd, true
	case m.state == stateResult || m.state == stateError:
		next, cmd = m.showInput()
		return next, cmd, true
	}
	return m, nil, false
}

// showInput goes back to an empty input screen.
func (m TUIModel) showInput() (TUIModel, tea.Cmd) {
	m.state = stateInput
	m.textInput.SetValue("")
	m.textInput.Focus()
	return m, textinput.Blink
}

// startQuery queries a valid domain and shows an error for an invalid one.
func (m TUIModel) startQuery(input string) (TUIModel, tea.Cmd) {
	domain, err := normalizeDomain(input)
	if err != nil {
		m.errorMsg = "Geçersiz domain: " + err.Error()
		m.state = stateError
		return m, nil
	}
	m.currentQuery = domain
	m.state = stateQuerying
	m.textInput.Blur()
	m.stopQuery()
	ctx, cancel := context.WithCancel(context.Background())
	m.cancelQuery = cancel
	m.queryID++
	return m, m.queryDomain(ctx, domain)
}

// selectNextHistory puts the next history domain, newest first, in the input.
func (m TUIModel) selectNextHistory() TUIModel {
	if m.state != stateInput || len(m.history) == 0 {
		return m
	}
	m.tabIndex = (m.tabIndex + 1) % len(m.history)
	m.textInput.SetValue(m.history[len(m.history)-1-m.tabIndex].Domain)
	m.textInput.CursorEnd()
	return m
}

// handleQueryMsg shows a finished query and records it in the history.
func (m TUIModel) handleQueryMsg(msg QueryMsg) TUIModel {
	// Ignore results from a cancelled query, also when a new query for the
	// same domain started
	if m.currentQuery == "" || msg.ID != m.queryID || msg.Domain != m.currentQuery {
		return m
	}

	item := HistoryItem{Domain: m.currentQuery, Timestamp: time.Now()}
	if msg.Error != nil {
		m.errorMsg = msg.Error.Error()
		m.state = stateError
		item.Error = m.errorMsg
	} else {
		m.result = msg.Result
		m.duration = msg.Duration
		m.state = stateResult
		item.Result = msg.Result
		item.duration = msg.Duration
	}
	m.history = upsertHistory(mergeHistory(m.history), item)

	m.notice = ""
	if err := saveHistory(m.history); err != nil {
		m.notice = err.Error()
	}
	return m
}

// queryDomain performs the domain query asynchronously
func (m TUIModel) queryDomain(ctx context.Context, domain string) tea.Cmd {
	return func() tea.Msg {
		startTime := time.Now()
		html, err := queryWithRetries(ctx, func(ctx context.Context, retry int) (string, *attemptFailure) {
			return m.attemptQuery(ctx, domain, retry)
		})
		if err != nil {
			return QueryMsg{ID: m.queryID, Domain: domain, Error: err}
		}
		result := parseHTML(html, domain)
		return QueryMsg{
			ID:       m.queryID,
			Domain:   domain,
			Result:   result,
			Duration: time.Since(startTime),
		}
	}
}

// attemptQuery runs one silent CAPTCHA, solve and query round with a new session.
func (m TUIModel) attemptQuery(ctx context.Context, domain string, retry int) (string, *attemptFailure) {
	captchaResult, err := getCaptcha(ctx, m.config, nil)
	if err != nil {
		return "", &attemptFailure{err: err, delay: calculateRetryDelay(retry)}
	}

	captchaCode, err := solveCaptchaWithGemini(ctx, captchaResult.ImageBuffer, m.config)
	if err != nil {
		return "", &attemptFailure{err: err, permanent: isPermanentError(err), delay: geminiRetryDelay(err, retry)}
	}

	html, err := sorgulaSite(ctx, domain, captchaCode, captchaResult.Session, m.config)
	if err != nil {
		return "", &attemptFailure{err: err, delay: calculateRetryDelay(retry)}
	}
	if isCaptchaError(html) {
		return "", &attemptFailure{err: fmt.Errorf("CAPTCHA kodu hatalı"), delay: calculateRetryDelay(retry)}
	}
	return html, nil
}

// View implements tea.Model
func (m TUIModel) View() tea.View {
	view := tea.NewView(m.render())
	view.AltScreen = true
	return view
}

// render returns the text of the current screen. It holds no emoji that joins
// several characters, because terminals disagree about the width of those and
// the renderer then cuts the line.
func (m TUIModel) render() string {
	if m.quitting {
		return "\n  👋 Görüşürüz!\n\n"
	}

	var s strings.Builder

	// Title
	s.WriteString("\n")
	s.WriteString(" ")
	s.WriteString(titleStyle.Render("🔍 GİH Sorgu"))
	s.WriteString("\n\n")
	s.WriteString(" ")
	s.WriteString(subtitleStyle.Render("Güvenli İnternet Hizmeti Sorgu Aracı"))
	s.WriteString("\n\n")

	switch m.state {
	case stateInput:
		s.WriteString(" Domain girin:\n")
		s.WriteString(inputStyle.Render(m.textInput.View()))
		s.WriteString("\n")
		s.WriteString(m.renderHistory())
		s.WriteString("\n")
		s.WriteString(m.renderInputHelp())

	case stateQuerying:
		s.WriteString(" ")
		s.WriteString(statusStyle.Render(fmt.Sprintf("⏳ %s sorgulanıyor...", m.currentQuery)))
		s.WriteString("\n\n")
		s.WriteString(" Lütfen bekleyin...\n")
		s.WriteString(m.renderHelp("esc: iptal", "ctrl+c: çıkış"))

	case stateResult:
		s.WriteString(m.renderResult())
		s.WriteString("\n")
		s.WriteString(m.renderNotice())
		s.WriteString(m.renderHelp("enter/esc: yeni sorgu", "ctrl+c: çıkış"))

	case stateError:
		text := wrapText(fmt.Sprintf("❌ Hata: %s", m.errorMsg), m.width-1)
		s.WriteString(errorMsgStyle.MarginLeft(1).Render(text))
		s.WriteString("\n\n")
		s.WriteString(m.renderNotice())
		s.WriteString(m.renderHelp("enter/esc: yeni sorgu", "ctrl+c: çıkış"))
	}

	s.WriteString("\n")
	return s.String()
}

// wrapText continues a text on the next line where it is wider than width,
// because the terminal renderer cuts wider lines. Without a known width it
// returns the text unchanged.
func wrapText(text string, width int) string {
	if width <= 0 || lipgloss.Width(text) <= width {
		return text
	}
	return lipgloss.NewStyle().Width(width).Render(text)
}

// renderInputHelp lists the keys of the input screen.
func (m TUIModel) renderInputHelp() string {
	return m.renderHelp("enter: sorgula", "tab: geçmişten seç", "↑↓: kaydır", "esc: çıkış")
}

// renderHelp lists keys and starts a new line before a key that does not fit
// the window. Without a known width all keys stand in one line.
func (m TUIModel) renderHelp(keys ...string) string {
	const separator = " • "
	help := " " + keys[0]
	width := lipgloss.Width(help)
	for _, key := range keys[1:] {
		next := separator + key
		if m.width > 0 && width+lipgloss.Width(next) > m.width {
			next, width = " "+key, 0
			help += "\n"
		}
		help += next
		width += lipgloss.Width(next)
	}
	return help
}

// renderNotice shows the notice in its own line.
func (m TUIModel) renderNotice() string {
	if m.notice == "" {
		return ""
	}
	text := wrapText("⚠️ "+strings.ReplaceAll(m.notice, "\n", "; "), m.width-1)
	return lipgloss.NewStyle().MarginLeft(1).Render(text) + "\n"
}

// renderHistory renders the visible window of the query history
func (m TUIModel) renderHistory() string {
	if len(m.history) == 0 {
		return ""
	}

	var s strings.Builder
	visibleCount := m.getVisibleHistoryCount()

	// Header with scroll indicators
	scrollInfo := ""
	if len(m.history) > visibleCount {
		scrollInfo = fmt.Sprintf(" [%d/%d]", len(m.history)-m.historyOffset, len(m.history))
	}
	fmt.Fprintf(&s, "\n 📜 Geçmiş%s:\n", scrollInfo)

	if m.historyOffset < len(m.history)-visibleCount {
		s.WriteString("   ▲ (↑ daha eski)\n")
	}

	end := len(m.history) - m.historyOffset
	start := max(end-visibleCount, 0)
	for i := start; i < end; i++ {
		s.WriteString(m.history[i].render())
	}

	if m.historyOffset > 0 {
		s.WriteString("   ▼ (↓ daha yeni)\n")
	}
	return s.String()
}

// render renders one history line
func (item HistoryItem) render() string {
	icon := "✅"
	switch {
	case item.Error != "":
		icon = "❌"
	case item.Result != nil && !item.Result.Parsed:
		icon = "⚠️"
	case item.Result != nil && item.Result.EngelliMi:
		icon = "🚫"
	}
	timeAgo := formatTimeAgo(item.Timestamp)
	if item.Error == "" && item.duration > 0 {
		return fmt.Sprintf("   %s %s (%s, %s)\n", icon, item.Domain, timeAgo, formatDuration(item.duration))
	}
	return fmt.Sprintf("   %s %s (%s)\n", icon, item.Domain, timeAgo)
}

// renderResult renders the query result
func (m TUIModel) renderResult() string {
	if m.result == nil {
		return ""
	}

	text := describeResult(m.result, m.duration)
	blocks := []string{
		strings.Join(text.header, "\n"),
		text.style.Render(text.status),
		strings.Join(text.details, "\n"),
	}
	if text.message != "" {
		blocks = append(blocks, text.message)
	}
	content := strings.Join(blocks, "\n\n")
	return resultBoxStyle.Render(wrapText(content, m.width-resultBoxStyle.GetHorizontalFrameSize()))
}

// resultText holds the lines that describe a result. The TUI and the text
// output show the same lines and differ only in the frame around them.
type resultText struct {
	header  []string
	status  string
	style   lipgloss.Style // style of status in the TUI
	details []string
	message string // empty without a message of the site
}

// describeResult returns the lines for a result.
func describeResult(result *QueryResult, duration time.Duration) resultText {
	text := resultText{header: []string{"📌 Domain: " + result.Domain}}
	if duration > 0 {
		text.header = append(text.header, "⏱️  Sorgu Süresi: "+formatDuration(duration))
	}
	if result.Mesaj != nil {
		text.message = "📝 Mesaj: " + *result.Mesaj
	}

	if !result.Parsed {
		text.status, text.style = "⚠️ Durum: BİLİNMİYOR", errorMsgStyle
		text.details = []string{"Yanıt ayrıştırılamadı. Site yapısı değişmiş olabilir."}
		return text
	}
	text.status, text.style = "✅ Durum: ERİŞİLEBİLİR", accessibleStyle
	if result.EngelliMi {
		text.status, text.style = "🚫 Durum: ENGELLİ", blockedStyle
	}
	text.details = []string{
		"👪 Aile Profili: " + profileText(result.AileProfili),
		"👶 Çocuk Profili: " + childProfileText(result),
	}
	if result.EngelliMi && result.EngelTarihi != nil {
		text.details = append(text.details, "📅 Engel Tarihi: "+*result.EngelTarihi)
	}
	return text
}

// profileText returns the icon and the text of a profile status.
func profileText(status string) string {
	icon := "✅"
	if status == "engelli" {
		icon = "❌"
	}
	return icon + " " + profilDurum(status)
}

// childProfileText is profileText for the child profile. It also tells when the
// domain is closed only because nobody reviewed it yet.
func childProfileText(result *QueryResult) string {
	text := profileText(result.CocukProfili)
	if result.Incelenmemis {
		text += " (henüz incelenmemiş)"
	}
	return text
}

// profilDurum converts profile status to Turkish
func profilDurum(status string) string {
	if status == "engelli" {
		return "Engelli"
	}
	return "Erişilebilir"
}

// formatTimeAgo returns a short Turkish relative time string.
func formatTimeAgo(t time.Time) string {
	if t.IsZero() {
		return "?"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "şimdi"
	case d < time.Hour:
		return fmt.Sprintf("%d dk önce", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d sa önce", int(d.Hours()))
	case d < 30*24*time.Hour:
		return fmt.Sprintf("%d gün önce", int(d.Hours()/24))
	case d < 365*24*time.Hour:
		return fmt.Sprintf("%d ay önce", int(d.Hours()/24/30))
	default:
		return fmt.Sprintf("%d yıl önce", int(d.Hours()/24/365))
	}
}

// runTUI starts the TUI application
func runTUI(cfg *Config, opts ...tea.ProgramOption) error {
	model := NewTUIModel(cfg)
	logsDisabled.Store(true)
	p := tea.NewProgram(model, opts...)

	_, err := p.Run()
	return err
}

// ============================================================================
// INITIALIZATION
// ============================================================================

// proxyFromEnvironment returns the proxy that HTTP_PROXY, HTTPS_PROXY and
// NO_PROXY name for the request, or nil. It reads them at each request, because
// the .env file can set them after the start.
func proxyFromEnvironment(req *http.Request) (*url.URL, error) {
	return httpproxy.FromEnvironment().ProxyFunc()(req.URL)
}

// plainProxyFromEnvironment is proxyFromEnvironment for insecureClient. Go uses
// the TLS settings of a client also for the connection to an https:// proxy, so
// such a proxy would run without a certificate check and is refused.
func plainProxyFromEnvironment(req *http.Request) (*url.URL, error) {
	proxy, err := proxyFromEnvironment(req)
	if err == nil && proxy != nil && proxy.Scheme == "https" {
		return nil, errors.New("https:// proxy desteklenmiyor, http:// ile başlayan bir proxy adresi kullanın")
	}
	return proxy, err
}

func init() {
	// Secure HTTP client for Gemini API
	secureClient = &http.Client{
		Timeout: DefaultTimeout,
		Transport: &http.Transport{
			Proxy:                 proxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("çok fazla yönlendirme")
			}
			// Strip x-goog-api-key outside the first host and scheme. Go copies
			// the headers of the first request at each redirect, so a
			// comparison with the previous request would send the key again.
			if first := via[0].URL; req.URL.Host != first.Host || req.URL.Scheme != first.Scheme {
				req.Header.Del("x-goog-api-key")
			}
			return nil
		},
	}

	// Insecure HTTP client for guvenlinet.org.tr (cert chain issues)
	insecureClient = &http.Client{
		Timeout: DefaultTimeout,
		Transport: &http.Transport{
			Proxy:                 plainProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
			TLSClientConfig: &tls.Config{
				// Intentional: guvenlinet.org.tr serves an incomplete certificate
				// chain that fails standard verification. This client is used ONLY
				// for that host; Gemini traffic uses the separate secureClient.
				InsecureSkipVerify: true, // #nosec G402 -- deliberate, host-specific insecure client
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("çok fazla yönlendirme")
			}
			// Without a certificate check anybody in the network path can write
			// this redirect, also one to a local service
			if !isSiteAddress(req.URL) {
				return errors.New("GİH sitesi dışına yönlendirme reddedildi")
			}
			return nil
		},
	}
}

// isSiteAddress reports whether u belongs to the GİH site, the only one that
// insecureClient may talk to.
func isSiteAddress(u *url.URL) bool {
	if u.Scheme != "https" || (u.Port() != "" && u.Port() != "443") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "www.guvenlinet.org.tr" || host == "guvenlinet.org.tr"
}

// ============================================================================
// LOGGING
// ============================================================================

// log prints a diagnostic message, routed to stderr when logsToStderr is set
func log(format string, args ...any) {
	if logsDisabled.Load() {
		return
	}
	if logsToStderr {
		fmt.Fprintf(os.Stderr, format, args...)
	} else {
		fmt.Printf(format, args...)
	}
}

// logln prints a diagnostic message with newline, routed to stderr when logsToStderr is set
func logln(msg string) { log("%s\n", msg) }

// Levels of the --verbose lines
const (
	levelInfo  = "INFO"
	levelWarn  = "WARN"
	levelError = "ERROR"
)

// verbose writes a line with the time and a level to stderr in --verbose mode.
// Never pass a header, a cookie, a form field or a query string to it.
func verbose(level, format string, args ...any) {
	if verboseMode {
		fmt.Fprintf(os.Stderr, "%s %s %s\n", time.Now().Format("2006-01-02T15:04:05.000Z07:00"), level, fmt.Sprintf(format, args...))
	}
}

// send sends the request with client. In --verbose mode it describes each
// request, redirects included.
func send(client *http.Client, req *http.Request) (*http.Response, error) {
	if verboseMode {
		traced := *client
		traced.Transport = verboseTransport{client.Transport}
		client = &traced
	}
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		return resp, err
	}
	// The body is now the bare connection. No timeout and no cancellation ends
	// a read of it, so close it and let the caller report the status.
	if err := resp.Body.Close(); err != nil {
		return nil, err
	}
	resp.Body = http.NoBody
	return resp, nil
}

// verboseTransport writes one line for each request that next sends.
type verboseTransport struct{ next http.RoundTripper }

func (v verboseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	start := time.Now()
	// The query string of a redirect can hold a session key
	target := fmt.Sprintf("%s %s://%s%s", req.Method, req.URL.Scheme, req.URL.Host, req.URL.EscapedPath())
	resp, err := v.next.RoundTrip(req)
	if err != nil {
		verbose(levelError, "%s: %s (%s)", target, err, formatDuration(time.Since(start)))
		return nil, err
	}
	resp.Body = &verboseBody{ReadCloser: resp.Body, target: target, status: resp.StatusCode, start: start}
	return resp, nil
}

// verboseBody counts the bytes of a response body and writes the line of its
// request when the body is closed.
type verboseBody struct {
	io.ReadCloser
	target string
	status int
	size   int
	start  time.Time
}

func (b *verboseBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.size += n
	return n, err
}

func (b *verboseBody) Close() error {
	level := levelInfo
	if b.status >= http.StatusBadRequest {
		level = levelWarn
	}
	verbose(level, "%s: HTTP %d, %d byte, %s", b.target, b.status, b.size, formatDuration(time.Since(b.start)))
	return b.ReadCloser.Close()
}

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

// clamp restricts value to [min, max] range
func clamp(value, min, max int) int {
	if value < min {
		return min
	}
	if value > max {
		return max
	}
	return value
}

// formatDuration formats duration in human-readable form
func formatDuration(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	// Round before the split, so 59.996 seconds become a full minute
	if rounded := d.Round(10 * time.Millisecond); rounded < time.Minute {
		return fmt.Sprintf("%.2fs", rounded.Seconds())
	}
	d = d.Round(100 * time.Millisecond)
	return fmt.Sprintf("%dm %.1fs", d/time.Minute, (d % time.Minute).Seconds())
}

// ============================================================================
// .ENV FILE PARSER
// ============================================================================

// envFileVariables are the only variables that a .env file can set, in upper
// case. The file can come from a directory of somebody else, and other names
// reach further than the settings of this program: LD_PRELOAD runs code in a
// child process, SSL_CERT_FILE replaces the certificates that protect the API
// key.
var envFileVariables = map[string]bool{
	"GEMINI_API_KEY":    true,
	"GEMINI_MODEL":      true,
	"GEMINI_MAX_TOKENS": true,
	"USER_AGENT":        true,
	"RATE_LIMIT_DELAY":  true,
	"HTTPS_PROXY":       true,
	"HTTP_PROXY":        true,
	"NO_PROXY":          true,
}

// loadEnvFileAt loads environment variables from the .env file at envPath
func loadEnvFileAt(envPath string) (err error) {
	file, err := os.Open(envPath) // #nosec G304 -- user-supplied .env path is expected CLI input
	if err != nil {
		if os.IsNotExist(err) {
			return nil // Silent fail if .env doesn't exist
		}
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()

	// Report the loaded file to stderr (safe in both JSON and TUI modes,
	// since this runs before any stdout/alt-screen output).
	fmt.Fprintf(os.Stderr, "📄 .env yüklendi: %s\n", envPath)

	scanner := bufio.NewScanner(file)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := cleanLine(scanner.Text())

		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		key, value, problem := parseEnvLine(line)
		if problem != "" {
			fmt.Fprintf(os.Stderr, "⚠️ .env %s:%d: %s atlandı\n", envPath, lineNum, problem)
			continue
		}

		// Only set if not already defined (system env takes precedence)
		if os.Getenv(key) == "" {
			if err := os.Setenv(key, value); err != nil {
				return fmt.Errorf("%s:%d: %w", envPath, lineNum, err)
			}
		}
	}

	return scanner.Err()
}

// parseEnvLine splits a trimmed .env line on its first = sign. For a malformed
// line, problem names the reason to skip it.
func parseEnvLine(line string) (key, value, problem string) {
	rawKey, rawValue, found := strings.Cut(line, "=")
	if !found {
		return "", "", "'=' içermeyen satır"
	}

	// Strip optional `export ` prefix commonly used in shell dotenv files
	key = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rawKey), "export "))
	if key == "" {
		return "", "", "boş anahtarlı satır"
	}
	if !envFileVariables[strings.ToUpper(key)] {
		return "", "", fmt.Sprintf("desteklenmeyen değişken %q", key)
	}
	return key, unquote(strings.TrimSpace(rawValue)), ""
}

// unquote removes one pair of matching single or double quotes around value.
func unquote(value string) string {
	if len(value) < 2 {
		return value
	}
	first, last := value[0], value[len(value)-1]
	if first == last && (first == '"' || first == '\'') {
		return value[1 : len(value)-1]
	}
	return value
}

func envFilePaths() []string {
	paths := []string{}
	seen := map[string]bool{}

	addPath := func(path string) {
		cleanPath := filepath.Clean(path)
		if !seen[cleanPath] {
			paths = append(paths, cleanPath)
			seen[cleanPath] = true
		}
	}

	if exePath, err := os.Executable(); err == nil {
		addPath(filepath.Join(filepath.Dir(exePath), ".env"))
	}
	addPath(filepath.Join(".", ".env"))

	return paths
}

func loadEnvFile() error {
	var firstErr error
	for _, envPath := range envFilePaths() {
		if err := loadEnvFileAt(envPath); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// loadConfig loads and validates configuration
func loadConfig() (*Config, error) {
	cfg := &Config{
		GeminiAPIKey: os.Getenv("GEMINI_API_KEY"),
		GeminiModel:  os.Getenv("GEMINI_MODEL"),
		UserAgent:    os.Getenv("USER_AGENT"),
	}

	// Set defaults
	if cfg.GeminiModel == "" {
		cfg.GeminiModel = DefaultGeminiModel
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = DefaultUserAgent
	}

	// Parse GEMINI_MAX_TOKENS
	if maxTokens := os.Getenv("GEMINI_MAX_TOKENS"); maxTokens != "" {
		if val, err := strconv.Atoi(maxTokens); err == nil {
			cfg.GeminiMaxTokens = clamp(val, 1, MaxTokensCap)
		}
	}
	if cfg.GeminiMaxTokens == 0 {
		cfg.GeminiMaxTokens = DefaultMaxTokens
	}

	// Parse RATE_LIMIT_DELAY; 0 turns the delay off
	cfg.RateLimitDelay = DefaultRateLimitDelay
	if val, err := strconv.Atoi(os.Getenv("RATE_LIMIT_DELAY")); err == nil {
		cfg.RateLimitDelay = clamp(val, 0, MaxRateLimit)
	}

	// Validation
	if cfg.GeminiAPIKey == "" {
		return nil, errNoAPIKey
	}
	if err := checkProxySettings(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// errNoAPIKey is the configuration error that printAPIKeyHelp explains.
var errNoAPIKey = errors.New("GEMINI_API_KEY gerekli")

// printConfigError prints a configuration error in text form.
func printConfigError(err error) {
	fmt.Fprintf(os.Stderr, "❌ %s\n", err)
	if errors.Is(err, errNoAPIKey) {
		printAPIKeyHelp()
	}
}

// checkProxySettings reports a proxy variable with an unusable address. The
// httpproxy package ignores such an address or uses a wrong host, so the
// requests would leave the machine without the proxy. The error does not hold
// the address, because that can hold a password.
func checkProxySettings() error {
	// Windows ignores the case of the names, so the documented one comes first
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if value := os.Getenv(name); value != "" && !isProxyAddress(value) {
			return fmt.Errorf("%s geçerli bir proxy adresi değil (örn. http://proxy.example.com:8080), paroladaki özel karakterleri percent-encoding ile yazın (örn. # için %%23)", name)
		}
	}
	return nil
}

// isProxyAddress reports whether value is a proxy address with a supported
// scheme, or without one, which means http. A path, query or fragment is the
// sign of a password whose special characters are not escaped.
func isProxyAddress(value string) bool {
	if !strings.Contains(value, "://") {
		value = "http://" + value
	}
	u, err := url.Parse(value)
	if err != nil || u.Hostname() == "" || strings.Trim(u.Path, "/")+u.RawQuery+u.Fragment != "" {
		return false
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
		return true
	}
	return false
}

// ============================================================================
// DOMAIN VALIDATION
// ============================================================================

// isASCIILetter reports whether r is an ASCII letter.
func isASCIILetter(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

// isASCIIDigit reports whether r is an ASCII digit.
func isASCIIDigit(r rune) bool {
	return r >= '0' && r <= '9'
}

// normalizeDomain returns the valid domain of a user input. The input can be a
// domain, a pasted address or a name with letters outside ASCII, which becomes
// its punycode form.
func normalizeDomain(input string) (string, error) {
	domain := hostOf(strings.TrimSpace(input))
	// The idna package turns invalid bytes into a different valid name
	if !utf8.ValidString(domain) {
		return "", errors.New("metin UTF-8 biçiminde değil, dosyayı UTF-8 olarak kaydedin")
	}
	if !isASCII(domain) {
		ascii, err := idna.Lookup.ToASCII(domain)
		if err != nil {
			return "", fmt.Errorf("domain punycode biçimine çevrilemedi: %w", err)
		}
		domain = ascii
	}
	if err := validateDomain(domain); err != nil {
		return "", err
	}
	return domain, nil
}

// hostOf returns the host of an address with or without a scheme. An input that
// is no address comes back unchanged, so the validation names its problem.
func hostOf(input string) string {
	scheme, rest, hasScheme := strings.Cut(input, "://")
	if !hasScheme || strings.ContainsAny(scheme, "/?#") {
		scheme, rest, hasScheme = "", input, false
	}
	// Only the host matters, so an invalid escape behind it does no harm
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		rest = rest[:end]
	}
	address := "//" + rest
	if hasScheme {
		address = scheme + ":" + address
	}
	u, err := url.Parse(address)
	if err != nil || (u.User != nil && !hasScheme) {
		return input
	}
	return u.Hostname()
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// validateDomain checks a domain name and returns a specific error describing
// which rule failed, or nil if the domain is valid.
func validateDomain(domain string) error {
	d := strings.ToLower(strings.TrimSpace(domain))

	if d == "" {
		return fmt.Errorf("domain boş olamaz")
	}

	// Length check: 1-253 characters
	if len(d) > 253 {
		return fmt.Errorf("domain çok uzun (maksimum 253 karakter)")
	}

	// Must contain at least one dot
	if !strings.Contains(d, ".") {
		return fmt.Errorf("domain en az bir nokta içermeli (örn. example.com)")
	}

	labels := strings.Split(d, ".")
	for _, label := range labels {
		if err := validateLabel(label); err != nil {
			return err
		}
	}
	return validateTLD(labels[len(labels)-1])
}

// validateLabel checks one dot-separated part of a domain name.
func validateLabel(label string) error {
	// Each label: 1-63 characters
	if len(label) == 0 {
		return fmt.Errorf("boş etiket (ardışık nokta veya baştaki/sondaki nokta)")
	}
	if len(label) > 63 {
		return fmt.Errorf("etiket çok uzun (maksimum 63 karakter): %q", label)
	}

	// Cannot start or end with hyphen
	if label[0] == '-' || label[len(label)-1] == '-' {
		return fmt.Errorf("etiket tire ile başlayamaz veya bitemez: %q", label)
	}

	// Only ASCII alphanumeric and hyphen allowed
	for _, r := range label {
		if !isASCIILetter(r) && !isASCIIDigit(r) && r != '-' {
			return fmt.Errorf("etiket geçersiz karakter içeriyor (%q): %q", r, label)
		}
	}
	return nil
}

// validateTLD checks the last label of a domain name.
func validateTLD(tld string) error {
	if len(tld) < 2 {
		return fmt.Errorf("TLD en az 2 karakter olmalı: %q", tld)
	}

	// TLD must be ASCII letters only (unless punycode xn--)
	if !strings.HasPrefix(tld, "xn--") {
		for _, r := range tld {
			if !isASCIILetter(r) {
				return fmt.Errorf("TLD yalnızca ASCII harf içerebilir: %q", tld)
			}
		}
	}

	return nil
}

// ============================================================================
// COOKIE MANAGEMENT
// ============================================================================

// parseCookies extracts cookies from http.Cookie slice into a name-indexed map
func parseCookies(cookies []*http.Cookie) map[string]*http.Cookie {
	result := make(map[string]*http.Cookie)
	for _, c := range cookies {
		result[c.Name] = c
	}
	return result
}

// cookiesToString converts cookie map to header string, skipping nil or deleted cookies
func cookiesToString(cookies map[string]*http.Cookie) string {
	if len(cookies) == 0 {
		return ""
	}
	parts := make([]string, 0, len(cookies))
	for k, c := range cookies {
		if c == nil || c.Value == "" {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s=%s", k, c.Value))
	}
	return strings.Join(parts, "; ")
}

// isCookieDeleted reports whether a cookie is a server-initiated deletion
func isCookieDeleted(c *http.Cookie) bool {
	if c == nil {
		return true
	}
	if c.MaxAge < 0 {
		return true
	}
	if c.MaxAge == 0 && c.Value == "" {
		return true
	}
	if !c.Expires.IsZero() && c.Expires.Before(time.Now()) {
		return true
	}
	return false
}

// mergeCookies merges new cookies into an existing cookie map, respecting deletion and expiration
func mergeCookies(existing, incoming map[string]*http.Cookie) map[string]*http.Cookie {
	if existing == nil {
		existing = make(map[string]*http.Cookie)
	}
	for k, c := range incoming {
		if isCookieDeleted(c) {
			delete(existing, k)
		} else {
			existing[k] = c
		}
	}
	return existing
}

// ============================================================================
// HTTP HELPERS
// ============================================================================

// setDefaultHeaders sets common headers for GIH requests
func setDefaultHeaders(req *http.Request, cfg *Config) {
	req.Header.Set("User-Agent", cfg.UserAgent)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7")
	req.Header.Set("Accept-Encoding", "gzip, deflate") // No brotli in stdlib
	req.Header.Set("Origin", BaseURL)
	req.Header.Set("Referer", BaseURL+QueryPath)
	req.Header.Set("Connection", "keep-alive")
	req.Header.Set("DNT", "1")
	req.Header.Set("Sec-GPC", "1")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Sec-Fetch-Dest", "empty")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
}

// joinNew joins errs to err and skips an error that err already holds, such as
// a read error that Close returns again.
func joinNew(err error, errs ...error) error {
	for _, e := range errs {
		if e != nil && !errors.Is(err, e) {
			err = errors.Join(err, e)
		}
	}
	return err
}

// drainAndClose reads the rest of body so the connection can be reused, closes
// it and returns err joined with the errors of both steps.
func drainAndClose(body io.ReadCloser, err error) error {
	_, drainErr := io.Copy(io.Discard, body)
	return joinNew(err, drainErr, body.Close())
}

// newDeflateReader reads a "deflate" body. The HTTP standard means the zlib
// format, but some servers send raw deflate data without the zlib header.
func newDeflateReader(body io.Reader) (io.ReadCloser, error) {
	buffered := bufio.NewReader(body)
	header, err := buffered.Peek(2)
	if err != nil {
		return nil, fmt.Errorf("deflate yanıtı okunamadı: %w", err)
	}
	// RFC 1950: compression method 8 and a header that is a multiple of 31
	if header[0]&0x0f == 8 && (int(header[0])<<8|int(header[1]))%31 == 0 {
		return zlib.NewReader(buffered)
	}
	return flate.NewReader(buffered), nil
}

// decompressResponse reads body and decompresses it based on encoding. The
// caller closes body.
func decompressResponse(body io.Reader, encoding string) (data []byte, err error) {
	switch strings.ToLower(encoding) {
	case "gzip":
		reader, err := gzip.NewReader(io.LimitReader(body, MaxHTMLBodySize))
		if err != nil {
			return nil, err
		}
		defer func() { err = joinNew(err, reader.Close()) }()
		return io.ReadAll(io.LimitReader(reader, MaxHTMLBodySize))
	case "deflate":
		reader, err := newDeflateReader(io.LimitReader(body, MaxHTMLBodySize))
		if err != nil {
			return nil, err
		}
		defer func() { err = joinNew(err, reader.Close()) }()
		return io.ReadAll(io.LimitReader(reader, MaxHTMLBodySize))
	default:
		return io.ReadAll(io.LimitReader(body, MaxHTMLBodySize))
	}
}

// ============================================================================
// SESSION AND CAPTCHA
// ============================================================================

// getSession opens a session: it reads the cookies and the form token of the
// query page.
func getSession(ctx context.Context, cfg *Config) (session *SessionCache, err error) {
	logln("🔗 Session başlatılıyor...")

	req, err := http.NewRequestWithContext(ctx, "GET", BaseURL+QueryPath, nil)
	if err != nil {
		return nil, err
	}
	setDefaultHeaders(req, cfg)

	resp, err := send(insecureClient, req)
	if err != nil {
		return nil, fmt.Errorf("oturum isteği başarısız: %s", translateNetworkError(err))
	}
	defer func() { err = drainAndClose(resp.Body, err) }()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("oturum başarısız: HTTP %d", resp.StatusCode)
	}

	page, err := decompressResponse(resp.Body, resp.Header.Get("Content-Encoding"))
	if err != nil {
		return nil, &bodyReadError{stage: "oturum başarısız", cause: err}
	}
	token := firstGroup(csrfTokenRegex, string(page))
	if token == nil {
		return nil, fmt.Errorf("oturum başarısız: sayfada csrf_token bulunamadı")
	}

	cookies := parseCookies(resp.Cookies())
	log("✅ Session alındı: %d cookie\n", len(cookies))

	return &SessionCache{Cookies: cookies, CSRFToken: *token, LastUpdate: time.Now()}, nil
}

// getCaptcha downloads CAPTCHA image
func getCaptcha(ctx context.Context, cfg *Config, existingSession *SessionCache) (result *CaptchaResult, err error) {
	session := existingSession
	if session == nil || time.Since(session.LastUpdate) > SessionTTL {
		session, err = getSession(ctx, cfg)
		if err != nil {
			return nil, err
		}
	}

	logln("📥 CAPTCHA indiriliyor...")

	req, err := newCaptchaRequest(ctx, cfg, session.Cookies)
	if err != nil {
		return nil, err
	}

	resp, err := send(insecureClient, req)
	if err != nil {
		return nil, fmt.Errorf("CAPTCHA indirme başarısız: %s", translateNetworkError(err))
	}
	defer func() { err = drainAndClose(resp.Body, err) }()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("CAPTCHA indirme başarısız: HTTP %d", resp.StatusCode)
	}

	// Merge cookies
	newCookies := parseCookies(resp.Cookies())
	session.Cookies = mergeCookies(session.Cookies, newCookies)

	// Read image data
	imageData, err := io.ReadAll(io.LimitReader(resp.Body, MaxCaptchaSize))
	if err != nil {
		return nil, &bodyReadError{stage: "CAPTCHA indirme başarısız", cause: err}
	}

	if err := validateCaptchaImage(imageData); err != nil {
		return nil, err
	}

	log("✅ CAPTCHA indirildi: %d bytes\n", len(imageData))

	return &CaptchaResult{
		Session:     &SessionCache{Cookies: session.Cookies, CSRFToken: session.CSRFToken, LastUpdate: time.Now()},
		ImageBuffer: imageData,
	}, nil
}

// newCaptchaRequest builds the CAPTCHA image request for a session.
func newCaptchaRequest(ctx context.Context, cfg *Config, cookies map[string]*http.Cookie) (*http.Request, error) {
	// Build URL with random parameter
	captchaURL := fmt.Sprintf("%s%s?rnd=%f", BaseURL, CaptchaPath, rand.Float64()) // #nosec G404 -- cache-buster query param, not security-sensitive

	req, err := http.NewRequestWithContext(ctx, "GET", captchaURL, nil)
	if err != nil {
		return nil, err
	}

	// Establish the shared browser fingerprint, then override the
	// image-specific headers so all GIH requests share a consistent baseline
	// (Accept-Language, Sec-Fetch-Site, DNT, etc.).
	setDefaultHeaders(req, cfg)
	req.Header.Set("Accept", "image/png")
	req.Header.Set("Accept-Encoding", "identity") // No compression for images
	req.Header.Set("Sec-Fetch-Dest", "image")
	req.Header.Set("Sec-Fetch-Mode", "no-cors")

	// Add cookies (CRITICAL: don't add empty Cookie header)
	if cookieStr := cookiesToString(cookies); cookieStr != "" {
		req.Header.Set("Cookie", cookieStr)
	}
	return req, nil
}

// validateCaptchaImage checks the PNG signature and tells a WAF block page
// apart from other invalid responses.
func validateCaptchaImage(imageData []byte) error {
	if bytes.HasPrefix(imageData, []byte("\x89PNG\r\n\x1a\n")) {
		return nil
	}
	preview := string(imageData[:min(100, len(imageData))])
	if strings.Contains(preview, "Request Rejected") {
		return fmt.Errorf("CAPTCHA isteği WAF tarafından engellendi - cookie sorunu")
	}
	return fmt.Errorf("geçersiz CAPTCHA yanıtı: PNG değil")
}

// ============================================================================
// GEMINI API
// ============================================================================

// solveCaptchaWithGemini sends CAPTCHA to Gemini API for solving. Every error it
// returns is a GeminiStageError.
func solveCaptchaWithGemini(ctx context.Context, imageBuffer []byte, cfg *Config) (string, error) {
	logln("🤖 Gemini API ile CAPTCHA çözülüyor...")

	code, err := requestCaptchaCode(ctx, imageBuffer, cfg)
	if err != nil {
		return "", &GeminiStageError{Inner: err}
	}
	log("✅ CAPTCHA çözüldü: %s\n", code)
	return code, nil
}

// requestCaptchaCode sends the CAPTCHA image to Gemini and reads the code from
// the answer.
func requestCaptchaCode(ctx context.Context, imageBuffer []byte, cfg *Config) (code string, err error) {
	req, err := newGeminiRequest(ctx, imageBuffer, cfg)
	if err != nil {
		return "", err
	}

	resp, err := send(secureClient, req)
	if err != nil {
		return "", fmt.Errorf("Gemini API isteği başarısız: %s", translateNetworkError(err)) //nolint:staticcheck // ST1005: starts with proper noun "Gemini"
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxGeminiBodySize))
	if err != nil {
		return "", fmt.Errorf("Gemini API isteği başarısız: %s", translateNetworkError(err)) //nolint:staticcheck // ST1005: starts with proper noun "Gemini"
	}
	if resp.StatusCode != 200 {
		return "", geminiStatusError(resp, body, cfg.GeminiAPIKey)
	}

	text, err := parseGeminiText(body)
	if err != nil {
		return "", err
	}
	return cleanCaptchaCode(text)
}

// newGeminiRequest builds the generateContent request for a CAPTCHA image.
func newGeminiRequest(ctx context.Context, imageBuffer []byte, cfg *Config) (*http.Request, error) {
	// Encode image to base64
	base64Image := base64.StdEncoding.EncodeToString(imageBuffer)

	// Build request
	reqBody := GeminiRequest{
		Contents: []GeminiContent{{
			Parts: []GeminiPart{
				{Text: GeminiPrompt},
				{InlineData: &GeminiInlineData{
					MimeType: "image/png",
					Data:     base64Image,
				}},
			},
		}},
		GenerationConfig: GeminiGenerationConfig{
			Temperature:     0,
			MaxOutputTokens: cfg.GeminiMaxTokens,
		},
	}

	jsonBody, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}

	// Build URL
	apiURL := fmt.Sprintf(
		"https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent",
		cfg.GeminiModel,
	)

	req, err := http.NewRequestWithContext(ctx, "POST", apiURL, bytes.NewReader(jsonBody))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", cfg.GeminiAPIKey)
	return req, nil
}

// geminiStatusError turns a non-200 Gemini response into an error. A quota
// error carries the delay that the server asks for when it names one. Google
// names a suspended key in its message and users share error texts, so the
// message never holds apiKey.
func geminiStatusError(resp *http.Response, body []byte, apiKey string) error {
	var geminiErr GeminiError
	// A partly decoded body can still hold the message
	if err := json.Unmarshal(body, &geminiErr); err != nil {
		verbose(levelWarn, "Gemini hata yanıtı JSON değil: %s", err)
	}
	const placeholder = "[API anahtarı]"
	message := strings.ReplaceAll(geminiErr.Error.Message, apiKey, placeholder)
	if message == "" {
		// Replace before the cut, which could leave a part of the key
		message = bodyPreview(bytes.ReplaceAll(body, []byte(apiKey), []byte(placeholder)))
	}
	detail := fmt.Sprintf("HTTP %d [%s]: %s", resp.StatusCode, geminiErr.Error.Status, message)
	if geminiErr.hasReason("API_KEY_INVALID") {
		return fmt.Errorf("%w: %s", errGeminiAuth, detail)
	}

	switch resp.StatusCode {
	case 429:
		inner := fmt.Errorf("Gemini API kota aşıldı: %s", detail) //nolint:staticcheck // ST1005: starts with proper noun "Gemini"
		if delay := quotaRetryDelay(resp.Header, &geminiErr); delay > 0 {
			return &RetryAfterError{Inner: inner, RetryAfter: delay}
		}
		return inner
	case 401, 403:
		return fmt.Errorf("%w: %s", errGeminiAuth, detail)
	default:
		if resp.StatusCode/100 == 4 && resp.StatusCode != http.StatusRequestTimeout {
			return fmt.Errorf("%w: %s", errGeminiRequest, detail)
		}
		return fmt.Errorf("Gemini API hatası: %s", detail) //nolint:staticcheck // ST1005: starts with proper noun "Gemini"
	}
}

// quotaRetryDelay returns the delay of the Retry-After header, else the one of
// the error details, at most MaxRetryDelay. It is 0 when neither names one.
func quotaRetryDelay(header http.Header, geminiErr *GeminiError) time.Duration {
	if secs, err := strconv.Atoi(header.Get("Retry-After")); err == nil && secs > 0 {
		return time.Duration(min(secs, int(MaxRetryDelay/time.Second))) * time.Second
	}
	return min(geminiErr.retryDelay(), MaxRetryDelay)
}

// bodyPreview returns the first 200 bytes of a response body for an error text.
func bodyPreview(body []byte) string {
	if len(body) > 200 {
		return string(body[:200]) + "..."
	}
	return string(body)
}

// parseGeminiText returns the text of the first candidate in a Gemini response.
func parseGeminiText(body []byte) (string, error) {
	var geminiResp GeminiResponse
	if err := json.Unmarshal(body, &geminiResp); err != nil {
		return "", fmt.Errorf("Gemini yanıtı ayrıştırılamadı: %w", err) //nolint:staticcheck // ST1005: starts with proper noun "Gemini"
	}

	// Check for safety filter
	if geminiResp.PromptFeedback != nil && geminiResp.PromptFeedback.BlockReason != "" {
		return "", fmt.Errorf("Gemini güvenlik filtresi: %s", geminiResp.PromptFeedback.BlockReason) //nolint:staticcheck // ST1005: starts with proper noun "Gemini"
	}

	// Extract text
	if len(geminiResp.Candidates) == 0 {
		return "", fmt.Errorf("Gemini API boş yanıt döndü") //nolint:staticcheck // ST1005: starts with proper noun "Gemini"
	}

	candidate := geminiResp.Candidates[0]
	if candidate.FinishReason != "" && candidate.FinishReason != "STOP" {
		return "", fmt.Errorf("Gemini yanıt tamamlanamadı: %s", candidate.FinishReason) //nolint:staticcheck // ST1005: starts with proper noun "Gemini"
	}

	if len(candidate.Content.Parts) == 0 || candidate.Content.Parts[0].Text == "" {
		return "", fmt.Errorf("Gemini API metin yanıtı vermedi") //nolint:staticcheck // ST1005: starts with proper noun "Gemini"
	}

	return candidate.Content.Parts[0].Text, nil
}

// cleanCaptchaCode keeps the ASCII letters and digits of text in their original
// case and rejects a code with an impossible length.
func cleanCaptchaCode(text string) (string, error) {
	var captchaCode strings.Builder
	for _, r := range text {
		if isASCIILetter(r) || isASCIIDigit(r) {
			captchaCode.WriteRune(r)
		}
	}

	code := captchaCode.String()
	if len(code) < 4 || len(code) > 8 {
		return "", fmt.Errorf("geçersiz CAPTCHA çıktısı: %q -> %q (%d karakter)", text, code, len(code))
	}
	return code, nil
}

// ============================================================================
// GIH QUERY
// ============================================================================

// sorgulaSite queries a domain on GIH
func sorgulaSite(ctx context.Context, domain, captchaCode string, session *SessionCache, cfg *Config) (html string, err error) {
	log("\n🔍 Sorgulanıyor: %s\n", domain)

	// Build form data
	formData := url.Values{}
	formData.Set("csrf_token", session.CSRFToken)
	formData.Set("domain_name", domain)
	formData.Set("security_code", captchaCode)

	req, err := http.NewRequestWithContext(ctx, "POST", BaseURL+QueryPath, strings.NewReader(formData.Encode()))
	if err != nil {
		return "", err
	}

	setDefaultHeaders(req, cfg)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")

	// Add cookies (CRITICAL: don't add empty Cookie header)
	cookieStr := cookiesToString(session.Cookies)
	if cookieStr != "" {
		req.Header.Set("Cookie", cookieStr)
	}

	resp, err := send(insecureClient, req)
	if err != nil {
		return "", fmt.Errorf("sorgu başarısız: %s", translateNetworkError(err))
	}
	defer func() { err = drainAndClose(resp.Body, err) }()

	if resp.StatusCode != 200 {
		return "", fmt.Errorf("sorgu başarısız: HTTP %d", resp.StatusCode)
	}

	// Decompress response
	encoding := resp.Header.Get("Content-Encoding")
	body, err := decompressResponse(resp.Body, encoding)
	if err != nil {
		return "", &bodyReadError{stage: "sorgu başarısız", cause: err}
	}

	// Validate response format
	contentType := resp.Header.Get("Content-Type")
	if !strings.Contains(contentType, "text/html") {
		return "", fmt.Errorf("beklenmedik yanıt formatı: %s", cleanText(contentType))
	}

	html = string(body)
	if message := siteMessage(formErrorRegex, html); message != nil && !isCaptchaError(html) {
		return "", &formError{message: *message}
	}
	return html, nil
}

// formError is a message of the site that refuses the form, because of the
// domain or because of the session.
type formError struct{ message string }

func (e *formError) Error() string { return "sorgu başarısız: " + e.message }

// isCaptchaError checks if the site rejected the CAPTCHA code
func isCaptchaError(html string) bool {
	return strings.Contains(html, "Güvenlik kodunu yanlış girdiniz")
}

// ============================================================================
// HTML PARSING
// ============================================================================

// parseHTML extracts query result from HTML response
func parseHTML(html, domain string) *QueryResult {
	result := &QueryResult{
		Domain: domain,
	}

	// The page around the result holds other alert boxes
	_, section, found := strings.Cut(html, `id="form-sonuc"`)
	profiles := profileRegex.FindAllStringSubmatch(section, -1)
	if !found || len(profiles) != 2 {
		return result
	}

	// The family profile is the first column, the child profile the second
	result.Parsed = true
	result.AileProfili = profileStatus(profiles[0][2])
	result.CocukProfili = profileStatus(profiles[1][2])
	result.EngelliMi = result.AileProfili == "engelli" || result.CocukProfili == "engelli"
	// A reviewed block has ✖ before the status, a domain without a review ⚠
	result.Incelenmemis = strings.Contains(profiles[1][1], "⚠")
	result.EngelTarihi = firstGroup(engelTarihiRegex, section)
	result.Mesaj = siteMessage(mesajRegex, section)
	return result
}

// siteMessage returns the message that re finds in the page, cut after
// MaxMessageLength characters. The program keeps it in the checkpoint and in
// the history, and the connection to the site does not prove who wrote it.
func siteMessage(re *regexp.Regexp, page string) *string {
	message := firstGroup(re, page)
	if message == nil {
		return nil
	}
	count := 0
	for i := range *message {
		if count == MaxMessageLength {
			short := strings.Clone((*message)[:i]) + "…"
			return &short
		}
		count++
	}
	return message
}

// profileStatus maps the profile text of the site to its status value.
func profileStatus(text string) string {
	if text == "Erişilemez" {
		return "engelli"
	}
	return "erisim"
}

// firstGroup returns the trimmed first capture group of re in s, or nil when
// re does not match. It copies the text, because a slice of s would keep the
// whole page in memory for as long as the result lives.
func firstGroup(re *regexp.Regexp, s string) *string {
	matches := re.FindStringSubmatch(s)
	if len(matches) < 2 {
		return nil
	}
	group := cleanText(strings.Clone(strings.TrimSpace(matches[1])))
	return &group
}

// cleanText removes the control characters of a remote text, because they can
// erase the terminal or write to the clipboard. A line break or tab becomes a
// space.
func cleanText(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case unicode.IsControl(r):
			return -1
		}
		return r
	}, s)
}

// ============================================================================
// OUTPUT FORMATTING
// ============================================================================

// writeOutput writes text and a line break to stdout. It reports a failed write
// on stderr and returns false.
func writeOutput(text string) bool {
	if _, err := fmt.Println(text); err != nil {
		fmt.Fprintf(os.Stderr, "❌ Çıktı yazılamadı: %s\n", err)
		return false
	}
	return true
}

// printResult prints result in text format. It returns false when the write
// failed.
func printResult(result *QueryResult, duration time.Duration) bool {
	double, single := strings.Repeat("═", 60), strings.Repeat("─", 60)
	text := describeResult(result, duration)

	lines := []string{"", double}
	lines = append(lines, text.header...)
	lines = append(lines, double, text.status, single)
	lines = append(lines, text.details...)
	if text.message != "" {
		lines = append(lines, single, text.message)
	}
	lines = append(lines, double, "")
	return writeOutput(strings.Join(lines, "\n"))
}

// outputJSON outputs result in JSON format. It returns false when the output
// failed.
func outputJSON(result *QueryResult, duration time.Duration) bool {
	durationMs := duration.Milliseconds()
	durationFormatted := formatDuration(duration)

	output := JSONOutput{
		Timestamp:              time.Now().UTC().Format(time.RFC3339),
		Status:                 true,
		QueryDuration:          &durationMs,
		QueryDurationFormatted: &durationFormatted,
		Domain:                 result.Domain,
		AileProfili:            result.AileProfili,
		CocukProfili:           result.CocukProfili,
		EngelliMi:              result.EngelliMi,
		Incelenmemis:           result.Incelenmemis,
		Parsed:                 result.Parsed,
		Mesaj:                  result.Mesaj,
		EngelTarihi:            result.EngelTarihi,
	}

	jsonBytes, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ JSON çıktısı oluşturulamadı: %s\n", err)
		return false
	}
	return writeOutput(string(jsonBytes))
}

// classifyError maps an error to a machine-readable error code.
func classifyError(err error) string {
	if err == nil {
		return ""
	}

	// Gemini API auth failures
	if errors.Is(err, errGeminiAuth) {
		return ErrorCodeAPIAuthError
	}

	// Other Gemini API failures
	if isGeminiError(err) {
		return ErrorCodeAPIError
	}

	errStr := err.Error()

	// CAPTCHA solved by Gemini but rejected by GIH
	if strings.Contains(errStr, "CAPTCHA kodu hatalı") {
		return ErrorCodeCaptchaSolveError
	}

	// Network or transport failures
	for _, text := range networkErrorTexts {
		if strings.Contains(errStr, text) {
			return ErrorCodeNetworkError
		}
	}

	return ErrorCodeGeneralError
}

// failureExitCode returns the exit code for the error code of a failed domain.
func failureExitCode(errorCode string) int {
	switch errorCode {
	case ErrorCodeNetworkError:
		return ExitNetworkError
	case ErrorCodeAPIError, ErrorCodeAPIAuthError:
		return ExitAPIError
	}
	return ExitGeneralError
}

// networkErrorTexts are the error message parts that mark a network or
// transport failure in classifyError.
var networkErrorTexts = []string{
	"sorgu başarısız",
	"CAPTCHA indirme başarısız",
	"oturum isteği başarısız",
	"oturum başarısız",
	"zaman aşımına uğradı",
	"sunucuya ulaşılamıyor",
	"sunucu bağlantıyı reddetti",
	"bağlantı sıfırlandı",
	"internet bağlantınızı",
	"geçersiz CAPTCHA yanıtı",
	"WAF tarafından engellendi",
}

// outputJSONError outputs error in JSON format. It returns false when the
// output failed.
func outputJSONError(output JSONErrorOutput) bool {
	output.Timestamp = time.Now().UTC().Format(time.RFC3339)

	jsonBytes, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ JSON hata çıktısı oluşturulamadı: %s\n", err)
		return false
	}
	return writeOutput(string(jsonBytes))
}

// ============================================================================
// CLI PARSING
// ============================================================================

// parseArgs parses command line arguments
func parseArgs() *CLIArgs {
	args := &CLIArgs{}
	osArgs := os.Args[1:]

	for i := 0; i < len(osArgs); i++ {
		arg := osArgs[i]

		switch arg {
		case "--help", "-h":
			args.ShowHelp = true
		case "--version", "-v":
			args.ShowVersion = true
		case "--json":
			args.JSONOutput = true
		case "--resume":
			args.Resume = true
		case "--verbose":
			args.Verbose = true
		case "--liste":
			if i+1 < len(osArgs) && isValue(osArgs[i+1]) {
				args.ListFile = osArgs[i+1]
				i++
			} else {
				args.setError("--liste seçeneği bir dosya adı gerektirir")
			}
		default:
			args.addDomain(arg)
		}
	}

	return args
}

// isValue reports whether an argument is a value and not an option.
func isValue(arg string) bool {
	return arg != "" && !strings.HasPrefix(arg, "-")
}

// addDomain adds a positional argument. No domain starts with a hyphen, so such
// an argument is a mistyped option.
func (a *CLIArgs) addDomain(arg string) {
	if strings.HasPrefix(arg, "-") {
		a.setError("bilinmeyen seçenek: " + arg)
		return
	}
	a.Domains = append(a.Domains, arg)
}

// setError keeps the first error of the arguments.
func (a *CLIArgs) setError(message string) {
	if a.Error == "" {
		a.Error = message
	}
}

// wantsTUI reports whether the program was started without any argument that
// needs a query.
func (a *CLIArgs) wantsTUI() bool {
	return len(a.Domains) == 0 && a.ListFile == "" && !a.JSONOutput && !a.Resume && !a.Verbose
}

// cleanLine removes the surrounding space of a text file line, and the UTF-8
// byte order mark that Windows editors write before the first line.
func cleanLine(line string) string {
	return strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
}

// loadDomainsFromFile reads domains from a file
func loadDomainsFromFile(filename string) (domains []string, err error) {
	file, err := os.Open(filename) // #nosec G304 -- user-supplied domain list path is expected CLI input
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("dosya bulunamadı: %s", filename)
		}
		if os.IsPermission(err) {
			return nil, fmt.Errorf("dosya okunamadı (izin reddedildi): %s", filename)
		}
		return nil, fmt.Errorf("dosya açılamadı %s: %w", filename, err)
	}
	defer func() { err = errors.Join(err, file.Close()) }()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := cleanLine(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			domains = append(domains, line)
		}
	}

	return domains, scanner.Err()
}

// showHelp displays help message
func showHelp() {
	fmt.Printf(`
╔════════════════════════════════════════════════════════════╗
║     Güvenli İnternet Hizmeti (GİH) Sorgu Aracı             ║
╚════════════════════════════════════════════════════════════╝

v%s

Kullanım:
  gih-sorgu                         İnteraktif TUI modu başlat
  gih-sorgu <domain>                Tek domain sorgula
  gih-sorgu [seçenekler] <domain>   Seçeneklerle sorgula

Seçenekler:
  --liste <dosya>     Dosyadan site listesi oku
  --resume            Önceki --liste çalıştırmasından devam et
  --json              JSON formatında çıktı
  --verbose           İstek ayrıntılarını zaman ve seviye ile stderr'e yaz
  --version, -v       Versiyon bilgisini göster
  --help, -h          Bu yardım mesajını göster

TUI Modu:
  Argümansız çalıştırıldığında interaktif arayüz açılır.
  - Domain girin ve Enter ile sorgulayın
  - Tab ile geçmişten seçim yapın
  - ↑/↓ ile geçmişte gezinin
  - Esc ile çıkın veya sonuç ekranından girişe dönün

Örnekler:
  gih-sorgu                             # TUI modu
  gih-sorgu discord.com                 # Tek domain
  gih-sorgu discord.com twitter.com     # Çoklu domain
  gih-sorgu --liste sites.txt           # Dosyadan
  gih-sorgu --liste sites.txt --resume  # Kaldığı yerden devam et
  gih-sorgu --json twitter.com          # JSON çıktı

Ortam Değişkenleri (.env dosyası veya sistem ortamı):
  GEMINI_API_KEY      Google Gemini API anahtarı (ZORUNLU)
  GEMINI_MODEL        Gemini model adı (varsayılan: gemini-3.5-flash-lite)
  GEMINI_MAX_TOKENS   Maksimum token sayısı (varsayılan: 256)
  RATE_LIMIT_DELAY    Sorgular arası bekleme ms (varsayılan: 500, 0: bekleme yok)
  USER_AGENT          HTTP istekleri için User-Agent (varsayılan: Firefox)
  HTTPS_PROXY         Proxy adresi, http:// ile başlamalı (varsayılan: yok)
  NO_PROXY            Proxy kullanılmayacak adresler, virgülle ayrılır

.env Dosyası Örneği:
  GEMINI_API_KEY=AIzaSy...your_api_key_here
  GEMINI_MODEL=gemini-3.5-flash-lite

API Anahtarı Alma:
  https://aistudio.google.com/app/apikey

Kaynak:
  https://www.guvenlinet.org.tr/sorgula
`, Version)
}

// printAPIKeyHelp prints instructions for supplying a Gemini API key.
func printAPIKeyHelp() {
	fmt.Println()
	fmt.Println("   Seçenek 1: .env dosyası oluşturun")
	fmt.Println("   GEMINI_API_KEY=your_api_key")
	fmt.Println()
	fmt.Println("   Seçenek 2: Ortam değişkeni ayarlayın")
	fmt.Println("   Windows: set GEMINI_API_KEY=your_api_key")
	fmt.Println("   Linux/Mac: export GEMINI_API_KEY=your_api_key")
	fmt.Println()
	fmt.Println("   API anahtarı almak için: https://aistudio.google.com/app/apikey")
}

// waitForEnter keeps a console window opened by double-click visible until the
// user presses Enter. End of input is not an error.
func waitForEnter() {
	if _, err := bufio.NewReader(os.Stdin).ReadBytes('\n'); err != nil && !errors.Is(err, io.EOF) {
		fmt.Fprintf(os.Stderr, "❌ %s\n", err)
	}
}

// ============================================================================
// MAIN
// ============================================================================

func main() {
	exitCode := run()
	os.Exit(exitCode)
}

func run() int {
	// Load .env file
	if err := loadEnvFile(); err != nil {
		fmt.Fprintf(os.Stderr, "⚠️ .env dosyası okunamadı: %s\n", err)
	}

	// Parse arguments
	args := parseArgs()

	// Set JSON output mode; keep stdout clean for JSON by routing logs to stderr
	jsonOutputMode = args.JSONOutput
	logsToStderr = args.JSONOutput
	verboseMode = args.Verbose
	if exitCode, done := handleInfoArgs(args); done {
		return exitCode
	}

	// No arguments = TUI mode
	if args.wantsTUI() {
		return runTUIMode()
	}
	return runQueries(args)
}

// handleInfoArgs handles --version, --help and argument errors. done reports
// that the program must exit with exitCode.
func handleInfoArgs(args *CLIArgs) (exitCode int, done bool) {
	switch {
	case args.ShowVersion:
		fmt.Printf("Güvenli İnternet Sorgu Aracı v%s (%s)\n", Version, BuildCommit)
		if BuildTime != "unknown" {
			fmt.Printf("Derleme: %s\n", BuildTime)
		}
		return ExitSuccess, true
	case args.ShowHelp:
		showHelp()
		return ExitSuccess, true
	case args.Error != "":
		printArgError(args.Error)
		return ExitInvalidArgs, true
	}
	return ExitSuccess, false
}

// printArgError reports a problem with the arguments in the output mode.
func printArgError(message string) {
	if jsonOutputMode {
		outputJSONError(JSONErrorOutput{Error: message, ErrorCode: ErrorCodeInvalidArgs})
		return
	}
	fmt.Fprintf(os.Stderr, "❌ %s\n", message)
}

// runTUIMode runs the interactive mode and returns the exit code.
func runTUIMode() int {
	cfg, err := loadConfig()
	if err != nil {
		printConfigError(err)
		fmt.Println()
		fmt.Print("   Çıkmak için Enter'a basın...")
		waitForEnter()
		return ExitConfigError
	}

	if err := runTUI(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "❌ TUI hatası: %s\n", err)
		fmt.Println()
		fmt.Print("Çıkmak için Enter'a basın...")
		waitForEnter()
		return ExitGeneralError
	}
	return ExitSuccess
}

// runQueries runs the headless mode for the given domains and returns the exit
// code.
func runQueries(args *CLIArgs) int {
	validDomains, invalid, ok := collectDomains(args)
	if !ok {
		return ExitInvalidArgs
	}

	// A single query keeps no checkpoint, so it cannot replace the one of an
	// interrupted batch
	progressFile := ""
	progress := &BatchProgress{}
	if len(validDomains) > 1 {
		progressFile = progressFileName(args.ListFile)
		if args.Resume {
			progress = resumeProgress(progressFile)
			validDomains = remainingDomains(validDomains, progress)
		}
	}

	cfg, err := loadConfig()
	if err != nil {
		if jsonOutputMode {
			outputJSONError(JSONErrorOutput{Error: err.Error(), ErrorCode: ErrorCodeConfigError})
		} else {
			printConfigError(err)
		}
		return ExitConfigError
	}
	printBatchHeader(cfg, validDomains)

	// Setup signal handling for graceful shutdown
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The first signal restores the default handling, so a second one kills
	// the program
	context.AfterFunc(ctx, stop)

	runner := &batchRunner{cfg: cfg, progressFile: progressFile, progress: progress, mergeSaves: args.Resume}
	if !runner.runAll(ctx, validDomains) {
		return ExitInterrupted
	}
	return runner.finish(len(validDomains), invalid)
}

// finish prints the summary of a batch with total domains and returns the exit
// code. The invalid domains count only when nothing else went wrong.
func (b *batchRunner) finish(total, invalid int) int {
	if !jsonOutputMode && total > 1 {
		b.printSummary(total, invalid)
	}
	if b.exitCode == ExitSuccess && invalid > 0 {
		return ExitInvalidArgs
	}
	return b.exitCode
}

// collectDomains returns the valid domains of the arguments and the list file,
// and the number of invalid ones. It reports an unreadable list or an empty
// result itself and returns false.
func collectDomains(args *CLIArgs) (valid []string, invalid int, ok bool) {
	// Load domains from file if specified
	if args.ListFile != "" {
		fileDomains, err := loadDomainsFromFile(args.ListFile)
		if err != nil {
			printArgError(err.Error())
			return nil, 0, false
		}
		args.Domains = append(args.Domains, fileDomains...)
	}

	valid, invalid = filterDomains(args.Domains)
	if len(valid) > 0 {
		return valid, invalid, true
	}
	// In JSON mode each invalid domain already has its own error object
	if !jsonOutputMode || invalid == 0 {
		printArgError("Geçerli domain bulunamadı")
	}
	return nil, invalid, false
}

// filterDomains skips duplicates (case-insensitive) and reports and counts the
// invalid domains.
func filterDomains(domains []string) (validDomains []string, invalid int) {
	seenDomains := make(map[string]bool, len(domains))
	for _, input := range domains {
		d, err := normalizeDomain(input)
		if err != nil {
			fmt.Fprintf(os.Stderr, "⚠️ Geçersiz domain atlandı (%s): %s\n", input, err)
			if jsonOutputMode {
				outputJSONError(JSONErrorOutput{Domain: &input, Error: err.Error(), ErrorCode: ErrorCodeInvalidArgs})
			}
			invalid++
			continue
		}
		key := strings.ToLower(d)
		if seenDomains[key] {
			continue
		}
		seenDomains[key] = true
		validDomains = append(validDomains, d)
	}
	return validDomains, invalid
}

// resumeProgress returns the completed part of the checkpoint file. It warns
// about a file it cannot read and starts with an empty progress.
func resumeProgress(progressFile string) *BatchProgress {
	loaded, err := loadBatchProgress(progressFile)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "⚠️ %s okunamadı, baştan başlanıyor: %s\n", progressFile, err)
		}
		return &BatchProgress{}
	}
	return completedOnly(loaded)
}

// completedOnly returns progress without unreadable results, which version 1.1.3
// and older stored as completed.
func completedOnly(progress *BatchProgress) *BatchProgress {
	completed := &BatchProgress{}
	for _, r := range progress.Results {
		if r != nil && r.Parsed {
			completed.add(r)
		}
	}
	return completed
}

// add records a readable result as completed.
func (bp *BatchProgress) add(result *QueryResult) {
	bp.Domains = append(bp.Domains, result.Domain)
	bp.Results = append(bp.Results, result)
}

// domainSet returns the completed domains in lower case.
func (bp *BatchProgress) domainSet() map[string]bool {
	set := make(map[string]bool, len(bp.Domains))
	for _, d := range bp.Domains {
		set[strings.ToLower(d)] = true
	}
	return set
}

// remainingDomains returns the domains that progress does not hold yet
// (case-insensitive).
func remainingDomains(domains []string, progress *BatchProgress) []string {
	completed := progress.domainSet()
	var remaining []string
	for _, d := range domains {
		if !completed[strings.ToLower(d)] {
			remaining = append(remaining, d)
		}
	}
	fmt.Fprintf(os.Stderr, "📂 Resume: %d/%d domain önceden tamamlanmış, %d kaldı\n", len(domains)-len(remaining), len(domains), len(remaining))
	return remaining
}

// printBatchHeader logs the banner, the domains and the active settings.
func printBatchHeader(cfg *Config, validDomains []string) {
	logln(`
╔════════════════════════════════════════════════════════════╗
║     Güvenli İnternet Hizmeti (GİH) Sorgu Aracı             ║
╚════════════════════════════════════════════════════════════╝
`)

	log("📋 Sorgulanacak %d site: %s\n", len(validDomains), strings.Join(validDomains, ", "))
	log("🤖 Model: %s | Max token: %d | Bekleme: %dms\n", cfg.GeminiModel, cfg.GeminiMaxTokens, cfg.RateLimitDelay)
	log("🌐 User-Agent: %s\n\n", cfg.UserAgent)
}

// maxFailuresInRow is the number of domains in a row that failed because of the
// same service after which a batch stops.
const maxFailuresInRow = 5

// batchRunner queries domains one after another and keeps the state they share.
type batchRunner struct {
	cfg            *Config
	progressFile   string // empty for a single query
	progress       *BatchProgress
	mergeSaves     bool          // keep the domains in progressFile; false lets the first save replace an old batch
	session        *SessionCache // nil makes the next attempt open a new session
	results        []*QueryResult
	exitCode       int
	failed         int    // domains without a result
	failingService string // service that failed for the last domains
	failuresInRow  int    // failed domains in a row because of failingService
	stopReason     string // why the batch must stop; empty while it can go on
}

// runAll queries the domains in order. It returns false when ctx was cancelled
// before the last domain was done.
func (b *batchRunner) runAll(ctx context.Context, domains []string) bool {
	var delay time.Duration // no wait before the first domain
	for i, domain := range domains {
		if waitFor(ctx, delay) != nil {
			b.reportInterrupted(len(domains))
			return false
		}
		delay = time.Duration(b.cfg.RateLimitDelay) * time.Millisecond

		if len(domains) > 1 {
			log("\n[%d/%d] %s\n", i+1, len(domains), domain)
		}
		if !b.queryDomain(ctx, domain) {
			if ctx.Err() != nil {
				b.reportInterrupted(len(domains))
				return false
			}
			b.reportStop(len(domains) - i - 1)
			return true
		}
	}
	return true
}

// reportStop tells why the batch stopped and how many domains it did not query.
func (b *batchRunner) reportStop(open int) {
	if b.stopReason == "" || open == 0 {
		return
	}
	message := fmt.Sprintf("%s, toplu sorgu durduruldu. %d domain sorgulanmadı.", b.stopReason, open)
	if jsonOutputMode {
		outputJSONError(JSONErrorOutput{Error: message, ErrorCode: ErrorCodeBatchStopped})
		return
	}
	fmt.Fprintf(os.Stderr, "\n⛔ %s\n", message)
}

// reportInterrupted tells how many domains were done before the cancellation. A
// failed or unreadable domain is not done, because --resume queries it again.
func (b *batchRunner) reportInterrupted(total int) {
	unknown := 0
	for _, r := range b.results {
		if !r.Parsed {
			unknown++
		}
	}
	message := fmt.Sprintf("İptal edildi. %d/%d site tamamlandı", len(b.results)-unknown, total)
	if b.failed > 0 {
		message += fmt.Sprintf(", %d hatalı", b.failed)
	}
	if unknown > 0 {
		message += fmt.Sprintf(", %d bilinmiyor", unknown)
	}
	message += "."
	if jsonOutputMode {
		outputJSONError(JSONErrorOutput{Error: message, ErrorCode: ErrorCodeInterrupted})
		return
	}
	fmt.Fprintf(os.Stderr, "\n⚠️ %s\n", message)
}

// queryDomain queries one domain and reports the outcome. It returns false when
// the batch must stop. A cancelled query has no outcome, so it stays open for
// --resume.
func (b *batchRunner) queryDomain(ctx context.Context, domain string) bool {
	startTime := time.Now()
	html, err := queryWithRetries(ctx, func(ctx context.Context, retry int) (string, *attemptFailure) {
		return b.attempt(ctx, domain, retry)
	})
	if err != nil {
		if ctx.Err() != nil {
			return false
		}
		return b.recordFailure(domain, err, time.Since(startTime))
	}
	return b.recordResult(parseHTML(html, domain), time.Since(startTime))
}

// printAttemptError prints the error of an attempt, unless the user cancelled it.
func printAttemptError(ctx context.Context, domain, label string, err error) {
	if ctx.Err() == nil {
		fmt.Fprintf(os.Stderr, "❌ %s: %s: %s\n", domain, label, err)
	}
}

// attempt runs one CAPTCHA, solve and query round. A Gemini failure keeps the
// session; every other failure drops it.
func (b *batchRunner) attempt(ctx context.Context, domain string, retry int) (string, *attemptFailure) {
	fail := func(err error, delay time.Duration) *attemptFailure {
		return &attemptFailure{
			err:       err,
			permanent: isPermanentError(err),
			delay:     delay,
			retryLog:  fmt.Sprintf("🔄 %s: %s sonra yeniden denenecek (%d/%d)...", domain, formatDuration(delay), retry+1, MaxRetries),
		}
	}
	captchaResult, err := getCaptcha(ctx, b.cfg, b.session)
	if err != nil {
		printAttemptError(ctx, domain, "CAPTCHA hatası", err)
		b.session = nil
		return "", fail(err, calculateRetryDelay(retry))
	}
	b.session = captchaResult.Session

	captchaCode, err := solveCaptchaWithGemini(ctx, captchaResult.ImageBuffer, b.cfg)
	if err != nil {
		printAttemptError(ctx, domain, "CAPTCHA çözülemedi", err)
		return "", fail(err, geminiRetryDelay(err, retry))
	}

	html, err := sorgulaSite(ctx, domain, captchaCode, b.session, b.cfg)
	if err != nil {
		printAttemptError(ctx, domain, "Sorgu hatası", err)
		b.session = nil
		return "", fail(err, calculateRetryDelay(retry))
	}
	if isCaptchaError(html) {
		log("⚠️ %s: CAPTCHA kodu hatalı!\n", domain)
		b.session = nil
		return "", fail(errors.New("CAPTCHA kodu hatalı"), calculateRetryDelay(retry))
	}
	return html, nil
}

// recordResult prints the result of a domain and saves a readable one as
// completed. An unreadable result stays open for --resume and sets the exit
// code, unless a failed domain already set it. So does a result that could not
// be printed; it also returns false, because the next one would be lost too.
func (b *batchRunner) recordResult(result *QueryResult, queryDuration time.Duration) bool {
	b.failuresInRow = 0
	b.results = append(b.results, result)
	printTo := printResult
	if jsonOutputMode {
		printTo = outputJSON
	}
	printed := printTo(result, queryDuration)
	if printed && result.Parsed {
		b.saveCompleted(result)
	} else if b.exitCode == ExitSuccess {
		b.exitCode = ExitGeneralError
	}
	return printed
}

// saveCompleted adds a result to the progress file of a batch.
func (b *batchRunner) saveCompleted(result *QueryResult) {
	if b.progressFile == "" {
		return
	}
	b.progress.add(result)
	if b.mergeSaves {
		b.mergeProgress()
	}
	if err := saveBatchProgress(b.progressFile, b.progress); err != nil {
		fmt.Fprintf(os.Stderr, "⚠️ İlerleme kaydedilemedi: %s\n", err)
		return
	}
	b.mergeSaves = true
}

// mergeProgress adds the completed domains of the progress file to the own
// ones, because a parallel batch can have saved since the last read. A file
// that cannot be read is replaced.
func (b *batchRunner) mergeProgress() {
	saved, err := loadBatchProgress(b.progressFile)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "⚠️ %s okunamadı, üzerine yazılıyor: %s\n", b.progressFile, err)
		}
		return
	}
	own := b.progress.domainSet()
	for _, r := range completedOnly(saved).Results {
		if !own[strings.ToLower(r.Domain)] {
			b.progress.add(r)
		}
	}
}

// recordFailure prints the error of a domain and sets the exit code. It returns
// false when too many domains in a row failed because of the same service, or
// when the error could not be printed.
func (b *batchRunner) recordFailure(domain string, err error, queryDuration time.Duration) bool {
	durationMs, durationFormatted := queryDuration.Milliseconds(), formatDuration(queryDuration)
	errorCode := classifyError(err)
	b.exitCode = failureExitCode(errorCode)
	b.failed++
	if jsonOutputMode {
		if !outputJSONError(JSONErrorOutput{
			QueryDuration:          &durationMs,
			QueryDurationFormatted: &durationFormatted,
			Domain:                 &domain,
			Error:                  err.Error(),
			ErrorCode:              errorCode,
		}) {
			return false
		}
	} else {
		fmt.Fprintf(os.Stderr, "❌ %s sorgulanırken hata (%s): %s\n", domain, durationFormatted, err)
	}

	return b.countFailure(failedService(err))
}

// failedService returns the service that every domain needs and that caused err.
// It is empty when the site refused only this domain.
func failedService(err error) string {
	if refused, ok := errors.AsType[*formError](err); ok && strings.Contains(refused.message, "Alan adını yanlış girdiniz") {
		return ""
	}
	if isGeminiError(err) {
		return "Gemini API"
	}
	return "guvenlinet.org.tr"
}

// countFailure counts the domains in a row that failed because of the same
// service. It returns false when the batch must stop.
func (b *batchRunner) countFailure(service string) bool {
	if service != b.failingService {
		b.failingService, b.failuresInRow = service, 0
	}
	b.failuresInRow++
	if service == "" || b.failuresInRow < maxFailuresInRow {
		return true
	}
	b.stopReason = fmt.Sprintf("%s art arda %d domainde başarısız oldu", service, b.failuresInRow)
	return false
}

// printSummary prints the result counts of a batch with total valid domains. The
// ones without a result or a failure were not queried.
func (b *batchRunner) printSummary(total, invalid int) {
	fmt.Println("\n📊 ÖZET")
	fmt.Println(strings.Repeat("═", 60))

	blocked := 0
	accessible := 0
	unknown := 0
	for _, r := range b.results {
		if !r.Parsed {
			unknown++
		} else if r.EngelliMi {
			blocked++
		} else {
			accessible++
		}
	}

	fmt.Printf("   🚫 Engelli: %d\n", blocked)
	fmt.Printf("   ✅ Erişilebilir: %d\n", accessible)
	if unknown > 0 {
		fmt.Printf("   ⚠️  Bilinmiyor: %d\n", unknown)
	}
	if b.failed > 0 {
		fmt.Printf("   ❓ Hatalı: %d\n", b.failed)
	}
	if open := total - len(b.results) - b.failed; open > 0 {
		fmt.Printf("   ⏸️  Sorgulanmadı: %d\n", open)
	}
	if invalid > 0 {
		fmt.Printf("   ⚠️  Geçersiz: %d\n", invalid)
	}
	fmt.Println(strings.Repeat("═", 60))
}
