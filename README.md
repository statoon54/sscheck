<p align="center">
  <img src="assets/logo/sscheck-icon.svg" alt="sscheck logo" width="128" height="128">
</p>

# sscheck - Security Headers Check

![GitHub Release](https://img.shields.io/github/v/release/statoon54/sscheck)

A Go implementation of [shcheck](https://github.com/santoru/shcheck) - a tool to analyze HTTP security headers on web servers.

## Features

- 🔒 Check for security headers on websites
- 🎨 Beautiful TUI with [Bubbletea](https://github.com/charmbracelet/bubbletea)
- 🚀 Fast concurrent scanning with worker pools
- 📊 JSON output support
- 🔧 Customizable headers and methods
- 🌐 Proxy support
- 📁 Batch scanning from file
- 🍪 Cookie security analysis (Secure, HttpOnly, SameSite flags)
- 🌍 CORS configuration analysis
- 🛡️ In-depth security policy analysis (inspired by [Mozilla Observatory](https://developer.mozilla.org/en-US/observatory/docs/tests_and_scoring))
- 📊 **Mozilla Observatory Scoring System** with grades (A+ to F)
- 🖥️ Native desktop GUI (`sscheck-gui`) built with [NSGo](https://nsgo.dev), light and dark themes
- ⚙️ Shared YAML configuration file, used by the CLI and the GUI
- 📑 Excel (`.xlsx`) export from the CLI and the GUI

## Security Headers Checked

| Header | Severity | Analysis |
| -------- | ---------- | -------- |
| Strict-Transport-Security (HSTS) | Error | max-age validation (≥6 months), preload requirements |
| Content-Security-Policy (CSP) | Warning | unsafe-inline, unsafe-eval, data:, broad sources, missing directives |
| X-Frame-Options | Warning | ALLOW-FROM deprecation warning |
| X-Content-Type-Options | Warning | Must be 'nosniff' |
| Referrer-Policy | Warning | Unsafe policy detection, multiple values support |
| Permissions-Policy | Warning | |
| Cross-Origin-Embedder-Policy | Warning | |
| Cross-Origin-Resource-Policy | Warning | cross-origin warning |
| Cross-Origin-Opener-Policy | Warning | |
| X-XSS-Protection | Deprecated | |
| X-Permitted-Cross-Domain-Policies | Deprecated | |
| Expect-CT | Deprecated | |

## Installation

```bash
go install github.com/statoon54/sscheck@latest
```

Or build from source:

```bash
git clone https://github.com/statoon54/sscheck.git
cd sscheck
go build -o sscheck .
```

## Usage

### Basic Usage

```bash
# Check a single target
sscheck https://example.com

# Check multiple targets
sscheck https://example.com https://google.com https://github.com

# Interactive TUI mode
sscheck -i https://example.com

# Load targets from file
sscheck --hfile targets.txt
```

### Options

```bash
Usage:
  sscheck [targets...] [flags]

Flags:
  -c, --cookie string        Set cookies for the request
      --config string        Path to the YAML config file (default: user config dir)
      --cookies              Display cookie security analysis
      --cors                 Display CORS configuration analysis
  -k, --deprecated           Display deprecated headers
  -d, --disable-ssl          Disable SSL/TLS certificate validation
  -f, --follow               Follow redirects (default true)
  -H, --header stringArray   Add custom headers (format: 'Header: value')
      --hfile string         Load a list of hosts from a file
  -h, --help                 help for sscheck
  -I, --info                 Display information disclosure headers
  -i, --interactive          Run in interactive mode with TUI
  -j, --json                 Output results in JSON format
  -m, --method string        HTTP method to use (GET, HEAD, POST, PUT, DELETE) (default "GET")
      --hsts-preload-check   Check the HSTS preload list (sends each domain to hstspreload.org)
      --no-redirect-check    Skip the HTTP to HTTPS redirection check
      --no-summary           Disable score summary table
  -p, --port string          Set a custom port to connect to
      --proxy string         Set a proxy (e.g., http://127.0.0.1:8080)
  -t, --timeout int          Request timeout in seconds (default 10)
  -w, --workers int          Number of concurrent workers (default 10)
  -x, --cache                Display caching headers
      --xlsx string          Write the results to an Excel (.xlsx) file
```

### Examples

```bash
# Check with custom port
sscheck -p 8443 https://example.com

# Check with custom headers
sscheck -H "Authorization: Bearer token" https://api.example.com

# Check with cookies
sscheck -c "session=abc123" https://example.com

# Use HEAD instead of GET (faster, no body, so no SRI or meta tag analysis)
sscheck -m HEAD https://example.com

# Show all information (info + cache + deprecated)
sscheck -I -x -k https://example.com

# JSON output for scripting
sscheck -j https://example.com | jq '.[] | .missing_headers'

# Through a proxy
sscheck --proxy http://127.0.0.1:8080 https://example.com

# Disable SSL verification
sscheck -d https://self-signed.example.com

# Batch scan with 20 workers
sscheck -w 20 --hfile large-hosts.txt

# Show the cookie analysis (GET is the default method)
sscheck --cookies https://example.com

# CORS configuration analysis (CORS headers are typically on APIs)
sscheck --cors https://api.example.com

# Full security analysis
sscheck --cookies --cors -I -x -k https://example.com

# Disable score summary table
sscheck --no-summary github.com google.com microsoft.com
```

### Important Notes

#### Target validation

A target is a host name (`example.com`), an IP address (`10.0.0.1`, scanned over http) or an `http://` / `https://` URL; the scheme may be in any case (`Https://` works). Anything else, such as `ftp://…`, `https//…` or a host name with spaces, is skipped with a warning on stderr, and sscheck exits with an error when no valid target is left. The desktop app refuses the same lines on import.

#### HTTP Method: GET vs HEAD

By default, sscheck uses the **GET** method, as Mozilla Observatory does: some sites, such as **Google.com**, send different headers with HEAD and GET, and only GET gives the same score as Observatory. The body is read only when the response is HTML (`text/html` or `application/xhtml+xml`, matched on the part of `Content-Type` before the first `;`) or has no `Content-Type`, and at most 2 MiB of it.

```bash
# GET method (default) - Google sends HSTS
./sscheck google.com

# HEAD method - Google doesn't send HSTS
./sscheck google.com -m HEAD
```

`-m HEAD` (or `method: HEAD` in the config file) is faster because no body is downloaded. If a HEAD request gets a 404 or 405, sscheck retries it with GET.

#### Subresource Integrity (SRI) Scoring

SRI is scored from the HTML of the page, so it is analyzed when the request that produced the response was a GET (the default, or the GET retry of a HEAD that got a 404 or 405) and the response is HTML. A plain `-m HEAD` scan has no body: no SRI rule, and the `<meta>` policies below are not read either.

```bash
# GET method (default) - SRI analyzed
./sscheck microsoft.com

# HEAD method - SRI not analyzed
./sscheck microsoft.com -m HEAD
```

The page is parsed with an HTML parser (`<script>` elements only; comments are ignored) and scored as Mozilla Observatory does. A script is external when its registrable domain differs from the page's, and a protocol-relative URL (`//host/x.js`) is never counted as secure. The result depends on the scripts:

- **+5 points**: SRI is used and external scripts are loaded securely (only granted from a score of 90)
- **-5 points**: external scripts over HTTPS without SRI
- **-20 points**: SRI is used but an external script is not loaded over HTTPS
- **-50 points**: external scripts without SRI and not loaded over HTTPS

sscheck also reads `<meta http-equiv="Content-Security-Policy">` and `<meta name="referrer">` from the same HTML and scores them with the headers, as Observatory does (`frame-ancestors`, `report-uri` and `sandbox` are ignored when deciding whether a page has a CSP; a `frame-ancestors` in a meta tag still counts for X-Frame-Options, as in Observatory). Meta tags are read only from responses declared as HTML; a response without `Content-Type` is used for SRI only.

## Interactive Mode

Run with `-i` for a beautiful terminal UI:

```bash
sscheck -i https://example.com https://google.com
```

Controls:

- `↑/↓` or `j/k`: Navigate between results
- `a`: Toggle show all headers
- `q` or `Esc`: Quit

## Desktop GUI

`sscheck-gui` is a native desktop app (macOS, Windows, Linux) built with [NSGo](https://nsgo.dev). It has four screens: **Import** (open a text file or paste a list of servers, one per line, duplicates are ignored), **Configuration** (every scan option, saved to the shared config file), **Results** (live progress, a table with a detail panel for the selected server) and **Summary** (key figures, grade distribution, most frequent missing headers, sites needing attention). The theme is **System**, **Light** or **Dark**.

| Light | Dark |
| ----- | ---- |
| ![sscheck-gui, light theme](docs/images/gui-light.png) | ![sscheck-gui, dark theme](docs/images/gui-dark.png) |

```bash
# Run the app with hot reload (from a clone of the repository)
make gui-dev

# Build the app (output in cmd/sscheck-gui/dist)
make gui

# Run the GUI tests (headless)
make gui-test
```

The GUI tools are run through `go tool nsgo`, so nothing needs to be installed besides Go. The scan always uses the **saved** configuration.

## Configuration file

The CLI and the GUI share one YAML file, written by the GUI's Configuration screen and read by the CLI. A missing file means the built-in defaults, so without a file `sscheck` behaves exactly as before.

Default location (`<user config dir>/sscheck/config.yaml`, as returned by Go's `os.UserConfigDir`):

| OS | Path |
| -- | ---- |
| Linux | `~/.config/sscheck/config.yaml` |
| macOS | `~/Library/Application Support/sscheck/config.yaml` |
| Windows | `%AppData%\sscheck\config.yaml` |

Use `--config <path>` to read another file. A complete example, with the default values:

```yaml
workers: 10            # concurrent workers, 1-100
timeout: 10            # request timeout in seconds, 1-300
method: GET            # GET, HEAD, POST, PUT or DELETE
follow_redirects: true
redirect_check: true   # HTTP to HTTPS redirection check (one more request per host; a scan can take up to about twice the timeout)
hsts_preload_check: false # opt-in: sends each scanned domain to hstspreload.org (a third party) to read the HSTS preload list
disable_ssl: false     # skip TLS certificate validation
port: ""               # custom port, empty or 1-65535
proxy: ""              # http://, https:// or socks5:// URL
cookie: ""             # Cookie header sent with each request
headers:               # extra request headers
  X-Example: value
show_info: false       # information disclosure headers
show_cache: false      # caching headers
show_deprecated: false # deprecated headers
show_cookies: false    # cookie security analysis
show_cors: false       # CORS analysis
no_summary: false      # hide the score summary table (CLI)
theme: system          # system, light or dark (GUI only)
```

Every key is optional: a missing key keeps its default, and unknown keys are ignored.

**Precedence:** command-line flags > config file > defaults. Only flags you pass explicitly override the file; headers given with `-H` are added to the `headers` of the file (the flag wins for the same name). An unreadable or invalid file stops the CLI with an error and exit code 1, there is no silent fallback. Only the file is validated, flag values keep their historical behavior. Options that only make sense on the command line (`--json`, `-i`, `--hfile`, `--xlsx`) are not part of the file.

**The file may contain secrets.** The `cookie` and the `headers` (for example `Authorization`) often hold tokens. sscheck writes the file atomically with permissions `0600` and creates its directory with `0700`; keep it that way, do not commit it and do not share it.

**HSTS preload list (opt-in, sends data to a third party).** With `--hsts-preload-check` (config `hsts_preload_check`, GUI toggle), every scanned domain is sent to `https://hstspreload.org/api/v2/status` to learn whether it is in Chromium's preload list, as Observatory does with its own copy of the list. It is the only feature that sends the scanned domains to a third party, which is why it is off by default; nothing is sent otherwise. A preloaded site gets `hsts-preloaded` (+5) whatever its header says, even with an untrusted certificate, and its HTTP to HTTPS redirections are scored `redirection-all-redirects-preloaded` when every host of the chain is preloaded. The lookup uses the proxy and the timeout, never the `cookie` or the custom `headers`, and answers are cached for the run. If hstspreload.org does not answer, there is no bonus and the HSTS header shows "preload status unavailable". IP addresses are never sent.

**Untrusted certificates.** Like Observatory, a site whose HTTPS certificate is not trusted is still scored (with the `hsts-invalid-cert` rule, -20): the request is repeated without verification and the error is shown (`certificate_error` in JSON). That repeated request, and the redirection check's unverified run, never send the `cookie` or the custom `headers`. Through an `https://` proxy, certificate errors are never retried without verification (the proxy would not be verified either). With `--disable-ssl`, certificates are not judged at all and credentials are sent as before.

## Excel export

Write the results to an Excel workbook after the scan:

```bash
sscheck --xlsx report.xlsx github.com google.com
sscheck --xlsx report.xlsx -j --hfile targets.txt   # also works with JSON output
```

`--xlsx` cannot be combined with `-i` (interactive mode). In the GUI, the **Export to Excel…** button of the Results and Summary screens opens a save dialog (suggested name `sscheck-YYYY-MM-DD-HHMM.xlsx`); it is disabled until a scan has finished.

The workbook has four sheets (named in French):

| Sheet | Content |
| ----- | ------- |
| `Récapitulatif` | Scan date, options used, key figures (servers, succeeded, errors, average score and grade), grade distribution, most frequent missing headers |
| `Résultats` | One row per server: target, effective URL, HTTP status, score, grade, safe and missing header counts, missing header list, error |
| `En-têtes` | One row per server and header: present or not, value, issues found, severity |
| `Règles` | One row per server and scoring rule: description, modifier, applied or not |

Scores are numbers (not text), so sorting and formulas work; header rows are frozen and filtered.

## Security Analysis

sscheck performs in-depth security analysis inspired by [Mozilla Observatory](https://developer.mozilla.org/en-US/observatory/docs/tests_and_scoring):

### Mozilla Observatory Scoring System

Each target receives a **score (0-145+)** and a **grade (A+ to F)** based on security header implementation:

#### Baseline Score

- Starting score: **100 points**

#### Penalties (reduced score)

- Missing CSP: **-25**
- CSP with `unsafe-inline` in script-src: **-20**
- CSP with `unsafe-eval`: **-10**
- Missing HSTS (on HTTPS): **-20**
- HSTS max-age < 6 months: **-10**
- Missing X-Content-Type-Options: **-5**
- Missing X-Frame-Options: **-20**
- Invalid headers: **-5 to -20**
- Session cookie without Secure flag: **-40**
- Session cookie without HttpOnly: **-30**
- Non-session cookies without Secure: **-5 to -20**
- CORS wildcard with credentials (CRITICAL): **-50**

#### Bonuses (increased score)

- All cookies secure + HttpOnly + SameSite: **+5**
- Private referrer policy (no-referrer, strict-origin, etc.): **+5**
- HSTS preloaded (`hsts-preloaded`): **+5**, see the HSTS preload list below
- X-Frame-Options present or CSP frame-ancestors: **+5**
- Cross-Origin-Resource-Policy same-origin/same-site: **+10**

#### Grade Scale

| Grade | Score Range |
| ------- | ------------- |
| **A+** | 100+ |
| **A** | 90-99 |
| **A-** | 85-89 |
| **B+** | 80-84 |
| **B** | 70-79 |
| **B-** | 65-69 |
| **C+** | 60-64 |
| **C** | 50-59 |
| **C-** | 45-49 |
| **D+** | 40-44 |
| **D** | 30-39 |
| **D-** | 25-29 |
| **F** | 0-24 |

#### Example Output

```bash
$ sscheck github.com
[*] Analyzing headers of github.com
[*] Effective URL: https://github.com

[+] 5 security header(s) present
[-] 4 security header(s) missing
📊 Observatory Score: 115 | Grade: A+
```

### Content-Security-Policy (CSP)

- Detects `unsafe-inline` and `unsafe-eval` usage
- Warns about `data:` URI schemes
- Identifies overly broad sources (`*`, `http:`, `https:`)
- Checks for missing critical directives (`default-src`, `script-src`, `object-src`)

### Strict-Transport-Security (HSTS)

- Validates `max-age` (minimum 6 months / 15768000 seconds)
- Detects `max-age=0` which disables HSTS
- Warns if `preload` is set without `includeSubDomains`
- **Bonus**: +5 points when the site is preloaded. By default (no lookup) the bonus is granted on the `preload` + `includeSubDomains` directives of a valid policy and described as "HSTS preload directive (not verified)"

### Cookie Security (`--cookies`)

- Checks for `Secure` flag (required for HTTPS)
- Checks for `HttpOnly` flag
- Validates `SameSite` attribute (Strict, Lax, None)
- Identifies session cookies and CSRF tokens

### CORS Configuration (`--cors`)

- Detects wildcard origin (`*`) allowing any domain
- Warns about `Access-Control-Allow-Credentials: true` with wildcards
- Identifies `null` origin which can be exploited

### Referrer-Policy

- Detects unsafe policies (`unsafe-url`, `no-referrer-when-downgrade`)
- Supports multiple comma-separated values (uses last valid value)

### X-Frame-Options

- Warns about deprecated `ALLOW-FROM` directive (use CSP `frame-ancestors` instead)

### Cross-Origin-Resource-Policy

- Warns when set to `cross-origin` (most permissive)

## JSON Output Format

```json
[
  {
    "target": "https://example.com",
    "effective_url": "https://www.example.com/",
    "status_code": 200,
    "score": 115,
    "grade": "A+",
    "present_headers": [
      {"name": "Strict-Transport-Security", "value": "max-age=31536000", "status": "ok"}
    ],
    "missing_headers": [
      {"name": "Content-Security-Policy", "severity": "warning"}
    ],
    "cookies": [
      {
        "name": "session_id",
        "secure": true,
        "httponly": true,
        "samesite": "Strict",
        "path": "/",
        "issues": []
      }
    ],
    "cors": {
      "allow_origin": "*",
      "allow_credentials": "false",
      "allow_methods": "GET, POST",
      "allow_headers": "Content-Type",
      "issues": ["CORS allows all origins with wildcard (*)"]
    },
    "safe_count": 5,
    "unsafe_count": 3
  }
]
```

## License

MIT License - see [LICENSE](LICENSE) for details.

## Author

- Franck Paszkowski - Université de Lille

## Credits

- Inspired by [shcheck](https://github.com/santoru/shcheck) by santoru
- Security analysis based on [Mozilla Observatory](https://developer.mozilla.org/en-US/observatory/docs/tests_and_scoring)
- Logo: gopher after Renée French's Go gopher, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)
- GUI built with [NSGo](https://nsgo.dev), Excel export with [excelize](https://github.com/xuri/excelize)
- Built with [Bubbletea](https://github.com/charmbracelet/bubbletea), [Lipgloss](https://github.com/charmbracelet/lipgloss) and [gookit/color](https://github.com/gookit/color)
