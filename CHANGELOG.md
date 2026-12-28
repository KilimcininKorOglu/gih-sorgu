# Changelog

All notable changes to this project will be documented in this file.

## [1.2.0] - 2026-12-28

### Added
- Accept pasted addresses and domain names with Turkish letters on the command line, in list files and in the TUI. An address is reduced to its host, and letters outside ASCII become punycode
- Use the proxy of `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`. An `https://` proxy address is not supported
- Mark domains that GİH has not reviewed yet, in the text output, in the TUI and in the new JSON field `incelenmemis`. `engelliMi` keeps its meaning
- `--verbose` writes a line with time and level to stderr for each HTTP request and failed attempt, without the API key, cookies or tokens
- Report `queryDuration` and `queryDurationFormatted` for a failed domain in the JSON output

### Changed
- Accept only the documented variables from a `.env` file. Set any other variable, such as `SSL_CERT_FILE`, in the system environment
- Keep the Gemini API key on the first host of a redirect, and refuse redirects that leave the GİH site
- Remove the API key from Gemini error messages, and control characters from every text of the site and of Gemini
- Skip history items without a valid domain, and read history and progress files only when they are regular files up to 100 MB
- Move the TUI to version 2 of Bubble Tea, Bubbles and Lip Gloss
- Build on Windows with the `Makefile` in Git Bash. `build.bat` is removed
- Run the tests on Windows and macOS too, check for known vulnerabilities on every push and every week, and update dependencies with Dependabot (CI)
- Rewrite the README

### Fixed

#### Exit codes and JSON output
- Exit with code 130 and the error code `INTERRUPTED` after Ctrl+C or SIGTERM, and stop the running query at once
- Exit with code 1 when the answer of the site cannot be read; it was 0
- Exit with code 2 when an invalid domain was skipped and nothing else failed; it was 0. The JSON output has an error object for each skipped domain
- Exit with code 1 for a rejected CAPTCHA code and for unclassified errors; it was the code of a network error
- Report every failure of the CAPTCHA solving as an API error, and an invalid API key as `API_AUTH_ERROR` without retries
- Report a connection that drops inside an answer of the site as `NETWORK_ERROR`
- Reject unknown options, and options without a domain, with exit code 2

#### Batch queries
- Stop a batch after five domains in a row that failed because of guvenlinet.org.tr, as for Gemini, and report the domains that were not queried. The JSON output has an error object with the code `BATCH_STOPPED`
- Query unreadable results again with `--resume`; they were stored as completed
- Keep the progress of an interrupted batch when a single domain is queried, and warn about a corrupt progress file
- Keep the domains of a parallel batch in the progress file
- Record a domain as completed only after its result was written
- Count only completed domains in the resume and cancellation messages

#### Gemini and network
- Wait as long as a Gemini quota error asks for, up to 30 seconds, and stop retrying permanent client errors
- Refuse an invalid proxy address instead of connecting directly, and name the proxy when the connection to it fails
- Show the remaining network errors in Turkish, also on Windows
- Read `deflate` answers in the zlib format, and refuse a protocol switch that made a query wait forever

#### TUI and history
- Load the backup when `history.json` is corrupt; the history opened empty and then replaced the backup
- Keep the queries of another running instance in the history
- Fit the input box, the key help, the history list and long messages to the window
- Stop `k` and `j` from scrolling the history while typing
- Ignore the late answer of a cancelled query for the same domain
- Write no log lines over the screen
- Mark unreadable results in the history; they had the icon of an accessible domain

#### Files and messages
- Read `.env` and list files that start with a UTF-8 BOM; the first line was skipped
- Reject a domain that is not valid UTF-8 instead of querying another name
- Write files through a new temporary file with a random name, so a prepared link cannot redirect a save
- Limit the length of the stored site message
- Name the domain and the wait time in the messages of failed attempts, and write warnings to stderr

## [1.1.3] - 2026-12-28

### Changed
- Use `gemini-3.5-flash-lite` as the default Gemini model, because Google no longer offers `gemini-2.5-flash` to new API users. If your `.env` file sets `GEMINI_MODEL=gemini-2.5-flash`, change it there too
- Raise the Go build floor to 1.26.12 to clear 18 standard-library CVEs that the code calls, and update `golang.org/x/text` to v0.45.0
- Limit the decompressed size of GIH responses to 10 MB
- Treat a negative `RATE_LIMIT_DELAY` as 0 instead of 500 ms
- Split large functions into smaller ones, and fail `make lint` on cyclomatic complexity above 10
- Align the README with the current behavior
- Give only the release job write access in the release workflow, and fill the release body from the matching CHANGELOG section
- Delete leftover build artifacts and caches on a daily schedule (CI)

### Fixed
- Support the redesigned query form of guvenlinet.org.tr; earlier versions fail every query with HTTP 404
- Turn the delay between queries off with `RATE_LIMIT_DELAY=0`; it was treated as 500 ms
- Keep the healthy history backup when `history.json` cannot be read or a write fails
- Drop the result of a cancelled query after a new query starts (TUI)
- Report read and close errors of HTTP responses, the domain list file, the `.env` file and standard input instead of ignoring them

## [1.1.2] - 2026-07-27

### Changed
- Raise the Go build floor to 1.25.12 to clear called standard-library CVEs and track it from go.mod in the release workflow
- Annotate accepted gosec findings and Gemini error strings in place instead of altering behavior, and handle remaining unchecked error returns

## [1.1.1] - 2026-07-26

### Added
- Cancel an in-progress query with Esc to return to input (TUI)
- Show query duration in the history list (TUI)
- `--resume` batch mode with a checkpoint file to continue interrupted runs
- Case-insensitive domain deduplication before querying
- `[N/total]` progress indicator in batch mode
- Machine-readable error codes (`errorCode`) in JSON error output
- Log the resolved configuration and loaded `.env` path at batch startup
- Extract the matching CHANGELOG entry for the GitHub release body (CI)

### Fixed
- Return specific domain validation errors instead of a generic message
- Send a Turkish `Accept-Language` header and a shared header baseline for GIH requests
- Handle JSON marshal errors in the JSON output functions
- Preserve the original error when opening the domain list file
- Drain the response body on non-200 paths for HTTP connection reuse
- Add granular dial, TLS, and response-header timeouts
- Warn on malformed `.env` lines instead of silently skipping them
- Validate the `Content-Type` header in the query response
- Extend `GeminiError` to capture code, status, and details, and handle unmarshal failures
- Add a circuit breaker to stop the batch after consecutive Gemini failures
- Respect the `Retry-After` header on Gemini 429 responses
- Use exponential backoff with jitter and skip retries for non-retriable 401/403 errors
- Reject non-ASCII Unicode domain labels; preserve original CAPTCHA case
- Display the relative timestamp and `Mesaj` field in the TUI
- Count unparseable batch results as unknown in the summary
- Include retries in the measured query duration
- Maintain a backup of `history.json` and write it atomically with 0600 permissions
- Add TTL and proactive refresh to the session cookie cache
- Preserve cookie attributes and respect server-initiated deletions
- Strip the `export` prefix from `.env` keys
- Wrap response body reads with `io.LimitReader` to prevent OOM
- Handle SIGINT/SIGTERM for graceful batch shutdown with a partial summary
- Strip `x-goog-api-key` on cross-domain redirects and validate redirect target host
- Route diagnostic output to stderr in JSON mode
- Use case-insensitive comparison for `Content-Encoding`
- Limit the CAPTCHA `Accept` header to `image/jpeg` to match validation
- Remove the arbitrary length heuristic from `isCaptchaError`
- Translate network and user-facing errors to Turkish
- Fall back to the default `RATE_LIMIT_DELAY` when the env value is invalid
- Bump `golang.org/x/sys` to v0.44.0 (CVE-2026-39824) and pin GitHub Actions to full SHAs
- Release only on manual tag creation and gate build/release behind lint and test

### Changed
- Enforce English comments and Turkish user-facing output across Go and build scripts
- Adopt Go 1.25 idioms flagged by modernize (e.g. `max` builtin)
- Add `test-race`, `test-cover`, `test-verbose`, and `bench` targets to `build.bat`
- Align `.env.example` User-Agent with the Firefox default and document `USER_AGENT` in help
- Remove the unused `width` field from `TUIModel` and separate log routing from JSON mode
- Extract duplicated API key help into a shared function
- Remove the orphaned GoReleaser config
- Add unit tests for pure functions

## [1.1.0] - 2026-03-21

### Added
- Interactive TUI mode with Bubbletea (domain input, query history, scroll)
- CLI mode with single/multi domain query support
- JSON output format (`--json` flag)
- Domain list file support (`--liste` flag)
- Gemini API powered automatic CAPTCHA solving
- Query history persistence in `history.json` (max 100 items)
- CI workflow and cross-platform build scripts
- Custom `.env` file parser for configuration

### Fixed
- Replace number key history selection with tab cycling to allow digit input in domains
- Detect unparseable HTML responses as unknown status instead of false-accessible
- Show error when `--liste` is used without a filename
- Return appropriate exit codes for network (4) and API (5) errors
- Log saveHistory errors to stderr instead of silently discarding
- Drain response body in getSessionCookies for HTTP connection reuse
- SSL bypass scoped only to guvenlinet.org.tr
- Handle non-JSON Gemini API error responses
- Improve domain validation with IDN support
- Add bounds validation for GEMINI_MAX_TOKENS
- Use in-memory buffer for CAPTCHA instead of file
- Make rate limit delay configurable
- Implement semantic exit codes
- Add error handlers on response streams
- Align TUI elements and deduplicate history

### Changed
- Update build files (Makefile, build.bat, .goreleaser.yml) for gih-sorgu project
- Remove deprecated rand.Seed call (Go 1.24 auto-seeds)
- Remove unused style variables (bgColor, helpStyle, historyStyle)
