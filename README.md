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

### Example output

A scan of a local test server that sends a Content-Security-Policy and an `X-Content-Type-Options` header, and nothing else (the port is explicit, so the redirection check is skipped). The output is the real one, with the colors removed; the order of the missing headers changes from one run to the next:

```text
$ sscheck http://127.0.0.1:8089
✓ Completed 1 targets (✓ 1 | ✗ 0)

=======================================================
 > sscheck - Security Headers Check
-------------------------------------------------------
[*] Analyzing headers of http://127.0.0.1:8089
[*] Effective URL: http://127.0.0.1:8089

[*] Header X-Content-Type-Options is present! (Value: nosniff)
[*] Header Content-Security-Policy is present!
Value:
	default-src: 'self'
	base-uri: 'none'
	form-action: 'self'
	object-src: 'none'
[!] Security header missing: Cross-Origin-Resource-Policy
[!] Security header missing: X-Frame-Options
[!] Security header missing: Cross-Origin-Embedder-Policy
[!] Security header missing: Expect-CT
[!] Security header missing: Permissions-Policy
[!] Security header missing: Cross-Origin-Opener-Policy
[!] Security header missing: X-XSS-Protection
[!] Security header missing: X-Permitted-Cross-Domain-Policies
[!] Security header missing: Referrer-Policy

[!] Possible information disclosure: Server (Value: BaseHTTP Python/3.15.3)

-------------------------------------------------------
[!] Analyzing headers for http://127.0.0.1:8089
[+] 2 security header(s) present
[-] 9 security header(s) missing
📊 Observatory Score: 60 | Grade: C+


 📋 APPLIED SCORING RULES

 Penalties:
   • HSTS not implemented, no HTTPS: -20
   • X-Frame-Options missing: -20

 Bonuses not applied (score < 90):
   • CSP implemented with no unsafe sources: +5
```

### Options

```bash
Usage:
  sscheck [targets...] [flags]

Flags:
  -x, --cache[=true|false]                Display caching headers
      --config string                     Path to the YAML config file (default: user config dir)
  -c, --cookie string                     Set cookies for the request
      --cookies[=true|false]              Analyze cookies for security issues (cookies are scored in every scan)
      --cors[=true|false]                 Analyze CORS configuration (typically on APIs)
  -k, --deprecated[=true|false]           Display deprecated headers
  -d, --disable-ssl[=true|false]          Disable SSL/TLS certificate validation
  -f, --follow[=true|false]               Follow redirects (default true)
  -H, --header stringArray                Add custom headers (format: 'Header: value')
  -h, --help[=true|false]                 help for sscheck
      --hfile string                      Load a list of hosts from a file
      --hsts-preload-check[=true|false]   Check the HSTS preload list (sends each domain to hstspreload.org)
  -I, --info[=true|false]                 Display information disclosure headers
  -i, --interactive[=true|false]          Run in interactive mode with TUI
  -j, --json[=true|false]                 Output results in JSON format
  -m, --method string                     HTTP method to use (GET, HEAD, POST, PUT, DELETE) (default "GET")
      --no-redirect-check[=true|false]    Skip the HTTP to HTTPS redirection check
      --no-summary[=true|false]           Disable score summary table
  -p, --port string                       Set a custom port to connect to
      --proxy string                      Set a proxy (e.g., http://127.0.0.1:8080)
  -t, --timeout int                       Request timeout in seconds (default 10)
  -v, --version[=true|false]              version for sscheck
  -w, --workers int                       Number of concurrent workers (default 10)
      --xlsx string                       Write the results to an Excel (.xlsx) file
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

`sscheck-gui` is a native desktop app (macOS, Windows, Linux) built with [NSGo](https://nsgo.dev). It has four screens: **Import** (open a text file or paste a list of servers, one per line, duplicates are ignored), **Configuration** (every scan option, saved to the shared config file), **Results** (live progress, a table with a detail panel for the selected server) and **Summary** (key figures, grade distribution, most frequent missing headers, a podium of the three best sites, sites needing attention). The theme is **System**, **Light** or **Dark**.

| Light | Dark |
| ----- | ---- |
| ![sscheck-gui, light theme](docs/images/gui-light.png) | ![sscheck-gui, dark theme](docs/images/gui-dark.png) |

Each screen of the app (light theme):

**Import**: paste or open the list of servers to scan.

![Import screen](docs/images/gui-import.png)

**Configuration**: every scan option, including the HTTP to HTTPS redirection check and the opt-in HSTS preload list lookup.

![Configuration screen](docs/images/gui-config.png)

**Results**: the table of sites with, for the selected one, its headers and its score breakdown.

![Results screen](docs/images/gui-results.png)

A long header value, such as a Content-Security-Policy, is cut to three lines in the detail panel; **View whole value** opens it in a window, one directive per row with its sources, with a button to copy it.

![Header value window](docs/images/gui-value.png)

**Summary**: key figures, grade distribution, the podium of the three best sites and the sites needing attention.

![Summary screen](docs/images/gui-summary.png)

### Install the desktop app

Download the files of your system from the [latest release](https://github.com/statoon54/sscheck/releases/latest) (`sscheck-gui-<version>-...`, checked by `sscheck-gui-checksums.txt`):

| System | File | Install |
| ------ | ---- | ------- |
| macOS (Apple Silicon) | `sscheck-gui-<version>-macos-arm64.dmg` | Open the disk image and drag **sscheck** into Applications |
| Debian, Ubuntu | `sscheck-gui-<version>-linux-x64.deb` | `sudo apt install ./sscheck-gui-<version>-linux-x64.deb` |
| Arch Linux | `sscheck-gui-<version>-linux-x64.pkg.tar.gz` | `sudo pacman -U sscheck-gui-<version>-linux-x64.pkg.tar.gz` |
| Any Linux (x64) | `sscheck-gui-<version>-linux-x64.AppImage` | `chmod +x sscheck-gui-<version>-linux-x64.AppImage`, then run it |

- **macOS**: the app is signed ad hoc, not with an Apple Developer ID, so Gatekeeper blocks the first launch. Right-click **sscheck** and choose **Open**, or allow it in System Settings > Privacy & Security > **Open Anyway**, or remove the quarantine flag: `xattr -dr com.apple.quarantine /Applications/sscheck.app`.
- **AppImage**: it needs FUSE 2 (`libfuse2`, or `libfuse2t64` on recent Ubuntu). Without it, run `./sscheck-gui-<version>-linux-x64.AppImage --appimage-extract-and-run`.
- Windows is not released yet; build it from source (below).

Build it from a clone of the repository:

```bash
# Run the app with hot reload (from a clone of the repository)
make gui-dev

# Build the app (output in cmd/sscheck-gui/dist)
make gui

# Run the GUI tests (headless)
make gui-test

# Package the app like a release (.dmg, .deb, Arch package, .AppImage)
make gui-dist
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
redirect_check: true   # HTTP to HTTPS redirection check (one more request, to port 80, per host; see the time bound below)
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

**HSTS preload list (opt-in, sends data to a third party).** With `--hsts-preload-check` (config `hsts_preload_check`, GUI toggle), the scanned domain is sent to `https://hstspreload.org/api/v2/status` to learn whether it is in Chromium's preload list, as Observatory does with its own copy of the list. That direct lookup happens only when the final URL is HTTPS. When the redirection check is also on, **every host of the HTTP to HTTPS redirect chain (up to 10) is sent too**, and these can be domains you did not list, for example a `www.` host or the host of a third party the site redirects to. It is the only feature that sends domains to a third party, which is why it is off by default; nothing is sent otherwise. A preloaded site gets `hsts-preloaded` (+5) whatever its header says, even with an untrusted certificate, and its HTTP to HTTPS redirections are scored `redirection-all-redirects-preloaded` when every host of the chain is preloaded. The lookup uses the proxy and the timeout, never the `cookie` or the custom `headers`, and answers are cached for the run. If hstspreload.org does not answer, there is no bonus and the HSTS header shows "preload status unavailable". IP addresses are never sent.

**Time bound.** A scan has three phases, each limited by the timeout (`-t`, 10 s by default): (1) the request to the site, (2) the HSTS preload lookup of the final site, only with `--hsts-preload-check`, and (3) the HTTP to HTTPS redirection check, on by default, whose preload lookups of the redirect chain (also only with `--hsts-preload-check`) run inside its own timeout. Phase 1 is one request with GET, repeated once for an untrusted certificate, and up to three with `-m HEAD` (the GET retry after a 404 or 405, the repeat after an untrusted certificate); each of these requests is limited by the timeout. The worst case is the sum of the phases that run: at most 3 timeouts without `--hsts-preload-check` with GET (2 for phase 1, 1 for phase 3), 4 with it, and one more with `-m HEAD`. A scan of a site that answers normally lasts a fraction of one timeout.

**Untrusted certificates.** Like Observatory, a site whose HTTPS certificate is not trusted is still scored (with the `hsts-invalid-cert` rule, -20): the request is repeated without verification and the error is shown (`certificate_error` in JSON). That repeated request, and the redirection check's unverified run, never send the `cookie`, the custom `headers` or the user and password of the target URL (`https://user:pass@host`, which Go would send as `Authorization: Basic`). Through an `https://` proxy, certificate errors are never retried without verification (the proxy would not be verified either). With `--disable-ssl`, certificates are not judged at all and credentials are sent as before. The user and password of a target URL are never shown: the terminal output, JSON, Excel and the desktop app print the address as `https://***@host`, and the desktop app opens it without them. `--disable-ssl` concerns the scanned sites only: the lookup of hstspreload.org always verifies its certificate, so behind a proxy that intercepts TLS the lookup fails and the HSTS header shows "preload status unavailable".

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

Each target receives a **score** and a **grade (A+ to F)**. sscheck follows the scoring of [Mozilla HTTP Observatory v1.7.2](https://github.com/mdn/mdn-http-observatory/tree/v1.7.2) (`src/grader/charts.js`), the engine behind the MDN Observatory. The copy of its score table kept in the repository is compared with upstream every week by a GitHub workflow (`tools/observatory-watch`), which opens an issue when they differ.

#### How the score is computed

- The starting score is **100 points**.
- Every rule below adds its modifier. Each Observatory test gives one result per site.
- **Bonuses (positive modifiers) are only granted when the score is 90 or more after all penalties.** Below 90 they are listed as not applied.
- The score never goes below 0. The grade scale is unchanged (see below).
- Rules with a modifier of 0 are not listed in the results.
- `html-not-parseable` is not implemented: Go's HTML parser accepts any document, as the parser of Observatory does.

#### Rules

| Observatory ID | Points | Meaning |
| -------------- | ------ | ------- |
| `csp-implemented-with-no-unsafe-default-src-none` | +10 | CSP with no unsafe source and `default-src 'none'` |
| `csp-implemented-with-no-unsafe` | +5 | CSP with no unsafe source |
| `csp-implemented-with-insecure-scheme-in-passive-content-only` | -10 | `http:` allowed in passive content only (for example `img-src`) |
| `csp-implemented-with-unsafe-eval` | -10 | `unsafe-eval` |
| `csp-implemented-with-unsafe-inline` | -20 | `unsafe-inline` in script-src (or default-src) |
| `csp-implemented-with-insecure-scheme` | -20 | `http:` or `ftp:` allowed in active content |
| `csp-header-invalid` | -25 | CSP header invalid |
| `csp-not-implemented` | -25 | CSP missing |
| `csp-not-implemented-but-reporting-enabled` | -25 | CSP missing, only `report-uri` or similar |
| `hsts-preloaded` | +5 | Site on the HSTS preload list (or, without lookup, `preload` and `includeSubDomains`) |
| `hsts-implemented-max-age-less-than-six-months` | -10 | HSTS `max-age` below 6 months |
| `hsts-not-implemented` | -20 | HSTS missing on HTTPS |
| `hsts-header-invalid` | -20 | HSTS header invalid |
| `hsts-not-implemented-no-https` | -20 | HTTP site, no HTTPS |
| `hsts-invalid-cert` | -20 | Certificate not trusted (HSTS not counted) |
| `redirection-off-host-from-http` | -5 | HTTP redirects to another host first |
| `redirection-not-to-https-on-initial-redirection` | -10 | First redirection not to HTTPS |
| `redirection-not-to-https` | -20 | Redirection chain does not end on HTTPS |
| `redirection-missing` | -20 | HTTP does not redirect to HTTPS |
| `redirection-invalid-cert` | -20 | Certificate not trusted on the redirect |
| `cookies-secure-with-httponly-sessions-and-samesite` | +5 | Cookies Secure, session cookies HttpOnly, SameSite set |
| `cookies-without-secure-flag-but-protected-by-hsts` | -5 | Cookie without Secure, HSTS enabled |
| `cookies-session-without-secure-flag-but-protected-by-hsts` | -10 | Session cookie without Secure, HSTS enabled |
| `cookies-without-secure-flag` | -20 | Cookie without Secure |
| `cookies-samesite-flag-invalid` | -20 | SameSite value invalid |
| `cookies-anticsrf-without-samesite-flag` | -20 | Anti-CSRF cookie without SameSite |
| `cookies-session-without-httponly-flag` | -30 | Session cookie without HttpOnly |
| `cookies-session-without-secure-flag` | -40 | Session cookie without Secure |
| `cross-origin-resource-sharing-implemented-with-universal-access` | -50 | CORS wildcard with credentials |
| `referrer-policy-private` | +5 | Private Referrer-Policy |
| `referrer-policy-unsafe` | -5 | Unsafe Referrer-Policy |
| `referrer-policy-header-invalid` | -5 | Referrer-Policy invalid |
| `sri-implemented-and-all-scripts-loaded-securely` | +5 | SRI used, all scripts loaded securely |
| `sri-implemented-and-external-scripts-loaded-securely` | +5 | SRI used, external scripts loaded securely |
| `sri-not-implemented-but-external-scripts-loaded-securely` | -5 | External scripts over HTTPS without SRI |
| `sri-implemented-but-external-scripts-not-loaded-securely` | -20 | SRI used, an external script not over HTTPS |
| `sri-not-implemented-and-external-scripts-not-loaded-securely` | -50 | External scripts without SRI, not over HTTPS |
| `x-content-type-options-not-implemented` | -5 | X-Content-Type-Options missing |
| `x-content-type-options-header-invalid` | -5 | X-Content-Type-Options invalid |
| `x-frame-options-implemented-via-csp` | +5 | CSP `frame-ancestors` |
| `x-frame-options-sameorigin-or-deny` | +5 | X-Frame-Options `SAMEORIGIN` or `DENY` |
| `x-frame-options-not-implemented` | -20 | X-Frame-Options missing |
| `x-frame-options-header-invalid` | -20 | X-Frame-Options invalid |
| `corp-implemented-with-same-origin` | +10 | CORP `same-origin` |
| `corp-implemented-with-same-site` | +10 | CORP `same-site` |
| `corp-header-invalid` | -5 | CORP invalid |
| `coep-implemented-with-require-corp` | +10 | COEP `require-corp` |
| `coep-implemented-with-credentialless` | +10 | COEP `credentialless` |
| `coep-header-invalid` | -5 | COEP invalid |
| `coop-implemented-with-same-origin` | +10 | COOP `same-origin` |
| `coop-implemented-with-same-origin-allow-popups` | +10 | COOP `same-origin-allow-popups` |
| `coop-implemented-with-noopener-allow-popups` | +10 | COOP `noopener-allow-popups` |
| `coop-header-invalid` | -5 | COOP invalid |

The rule IDs are the `id` of each entry of `score_rules` in the JSON output.

#### Changes from earlier versions

If you upgrade, expect these differences, and scores that move:

- **Default method is GET** (it was HEAD), as Observatory does; the body of an HTML response is read, up to 2 MiB. Use `-m HEAD` for the old behaviour (no body, so no SRI and no `<meta>` policies).
- **The HTTP to HTTPS redirection check is on by default**: one more request, to port 80, per host. Turn it off with `--no-redirect-check` (or `redirect_check: false`). A site with nothing on port 80, or scanned with `--port`, is never penalized for it.
- **An invalid certificate no longer fails the scan.** The site is scored, with `hsts-invalid-cert` (-20) and the certificate error shown. In JSON, such a result now has an empty `error` and the verification error in `certificate_error` (scripts that looked for a certificate error in `error` must read `certificate_error`). No credentials (cookie, custom headers, URL user and password) are sent on the unverified retry, and there is no unverified retry through an `https://` proxy.
- **JSON `score_rules[].id` values are now Observatory's IDs.** For example `csp-missing` is now `csp-not-implemented`, `hsts-missing` is `hsts-not-implemented`, `xfo-missing` is `x-frame-options-not-implemented` and `cookies-session-no-secure` is `cookies-session-without-secure-flag`. See the table above for every ID.
- **Cookies of the whole redirect chain are scored**, not only those of the final response.
- **The HSTS preload list lookup is opt-in** (`--hsts-preload-check`), see below.
- Rules and modifiers follow Observatory v1.7.2. Typical shifts: a perfect site goes from 130 to 135, an HTTP site without any header from 50 to 30.

#### Known differences from Observatory

The score follows Observatory v1.7.2, with these known exceptions:

- **Several CSP policies are not intersected.** With several `Content-Security-Policy` headers, comma-separated policies, or a header and a `<meta>` tag that set the same directive, Observatory computes the policy that the browser enforces (the intersection); sscheck does not.
- **No unverified retry through an `https://` proxy.** An untrusted certificate behind such a proxy makes the scan fail instead of being scored with `hsts-invalid-cert`.
- **The preload lookup is made only when the final URL is HTTPS** (Observatory looks the site up whenever it answers over HTTPS, even when its redirects end on an `http://` URL), and only with `--hsts-preload-check`.
- **CORS is judged on the response of the scan, and only with `--cors`.** Observatory sends a preflight `OPTIONS` request with an `Origin` header.
- **A redirect without a `Location` header ends the redirection chain** (Observatory requests a `/undefined` path).
- **Cookies set during the redirect chain are recorded, not sent back.** Observatory's cookie jar sends them on the later hops, so a site whose redirects depend on a cookie (a cookie check, for example) can answer differently.
- **No fallback to plain HTTP.** When the HTTPS request fails, sscheck reports the error; Observatory scores the site's HTTP answer instead.
- **Cookies with invalid bytes** are dropped by Go's parser, which Observatory's cookie jar keeps; an invalid `SameSite` value is matched to cookies by name.
- `html-not-parseable` is not implemented (see above).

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
- Reads the cookies of every response of the redirect chain, as Observatory's cookie jar does: a later response replaces a cookie with the same name, domain and path, and a cookie for another domain is refused. An invalid `SameSite` value is detected on the final response only, as upstream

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
