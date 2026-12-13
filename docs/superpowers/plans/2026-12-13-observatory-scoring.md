# Observatory Scoring Update Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bring sscheck's score up to Mozilla HTTP Observatory v1.7.2 (CLI and GUI share `internal/checker`) and watch Observatory for later changes with a weekly GitHub issue.

**Architecture:** Scoring becomes a table keyed by Observatory's own rule IDs, checked against a versioned snapshot of Observatory's table. Each missing rule is added as a pure decision function fed by data `Check` already collects, plus two new probes: an HTTP→HTTPS redirect check (on by default) and an hstspreload.org lookup (off by default). A small Go tool compares the snapshot with Observatory's latest release; a weekly workflow opens or updates an issue when they differ.

**Tech Stack:** Go 1.27.5, net/http, `golang.org/x/net/html` (already in the module graph; becomes direct), cobra flags, YAML config, NSGo GUI (`go tool nsgo`), GitHub Actions + `gh`.

**Spec:** `docs/superpowers/specs/2026-12-11-nsgo-gui-design.md`, section « Règles Observatory » (including « Décisions (2026-12-13) »).

## Global Constraints

- Observatory reference: mdn/mdn-http-observatory **v1.7.2** (2026-10-26), `src/grader/charts.js` `SCORE_TABLE`, IDs from `src/types.js` `Expectation`.
- Base score 100; every rule adds its modifier; **positive modifiers only apply when the score is ≥ 90 after all penalties** (`MINIMUM_SCORE_FOR_EXTRA_CREDIT`); the score never goes below 0; grade chart unchanged.
- `ScoreRule` gains `ID string \`json:"id"\``, the Observatory ID. Rules with modifier 0 are not added to `ScoreRules`.
- Rule descriptions are short English text (they show in CLI, JSON, Excel and GUI as today).
- Redirect check: **on by default**; `--no-redirect-check`, config `redirect_check` (default `true`), GUI toggle. Off: no redirection rule at all.
- HSTS preload check: **off by default**; `--hsts-preload-check`, config `hsts_preload_check` (default `false`), GUI toggle. It queries `https://hstspreload.org/api/v2/status?domain=<host>`; help text, README and GUI say that each scanned domain is sent to hstspreload.org. Off: `hsts-preloaded` (+5) is granted on the `preload` + `includeSubDomains` directives, described as "HSTS preload directive (not verified)".
- Default method: **GET** (Observatory fetches pages with GET); HEAD stays available with `-m HEAD` or `method: HEAD`. The body is read only for HTML responses, at most 2 MiB.
- `html-not-parseable` is not implemented (listed as ignored in code with its reason). SRI rules need the body, so they apply only with GET.
- GUI text in `cmd/sscheck-gui/locales/en.yaml` and `fr.yaml`; regenerate with `go tool nsgo i18n ./cmd/sscheck-gui/locales`.
- No new module dependency other than promoting `golang.org/x/net` to a direct requirement.
- Checks before each commit: `go test ./internal/... ./cmd/ ./tools/...`, `go tool nsgo test ./cmd/sscheck-gui/...` when the GUI is touched, `golangci-lint run ./...` (exit code checked, not piped).
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. No push.

## Review Focus

1. A target whose port 80 is closed or filtered (HTTPS-only site) or that has an explicit `--port`: the redirect check must give `redirection-not-needed-no-http` (0) or be skipped, never a penalty, and never wait beyond `Timeout`. → Task 8 tests.
2. hstspreload.org unreachable or slow: the scan still completes within `Timeout`, no bonus, and the HSTS header shows an issue "preload status unavailable". → Task 9 tests.
3. An existing config file without the new keys: `redirect_check` stays `true`, `hsts_preload_check` stays `false`. → Task 8 and 9 config tests.
4. `Set-Cookie` with `samesite=lax` (lower case) is valid; `SameSite=Strictt` or `SameSite=` is invalid. Go's `http.Cookie` hides this, so the raw header is read. → Task 4 tests.
5. CSP with `http:` only in `img-src` gives −10 (passive), not −20; `https:` alone is not an insecure scheme. → Task 3 tests.

---

### Task 1: Score table keyed by Observatory IDs

**Files:**
- Create: `internal/checker/testdata/observatory-score-table.json` (copy from `/private/tmp/claude-501/s/968809468037/scratchpad/obs/observatory-score-table.json`; format `{"source","version","file","rules":{id: modifier}}`, 77 rules)
- Create: `internal/checker/rules.go`
- Modify: `internal/checker/scoring.go` (drop `ObservatoryScoring`, `observatoryRules`, `createScoreRule`, `applyScorePenalty`), `internal/checker/headers.go:74` (`ScoreRule.ID`)
- Test: `internal/checker/rules_test.go`, existing `scoring_test.go`

**Interfaces:**
- Produces: `type rule struct{ Modifier int; Description string }`; `var scoreTable map[string]rule` with **every** snapshot ID except `html-not-parseable` (zero-modifier ones included, so the table mirrors Observatory); `var ignoredRules = map[string]string{"html-not-parseable": "Go's HTML parser accepts any document, as jsdom does"}`; `type scorer struct{ result *Result; bonuses []string }` with `func (s *scorer) add(id string)` (negative: applied and recorded now; positive: deferred; zero: ignored; unknown ID: panic) and `func (s *scorer) finish()` (clamp at 0, then apply or record-as-not-applied the bonuses).

- [ ] **Step 1: Write the failing tests** in `rules_test.go`:
  - `TestScoreTableMatchesObservatory`: load the snapshot; for each snapshot ID, either `ignoredRules` has it or `scoreTable[id].Modifier` equals the snapshot's modifier; `scoreTable` has no ID absent from the snapshot; every entry has a non-empty Description.
  - `TestScorerDefersBonuses`: `add("csp-not-implemented")` then `add("hsts-preloaded")` → score 75, bonus recorded with `Applied: false`; a clean scorer with `add("hsts-preloaded")` → 105, `Applied: true`; `add` of an unknown ID panics.
- [ ] **Step 2: Run** `go test ./internal/checker/ -run 'TestScoreTable|TestScorer'` — expect build failure (undefined `scoreTable`, `scorer`).
- [ ] **Step 3: Implement** `rules.go` and rewrite `applyObservatoryScoring` on `scorer`, keeping today's behaviour with this ID mapping: `csp-missing→csp-not-implemented`, `csp-unsafe-inline→csp-implemented-with-unsafe-inline`, `csp-unsafe-eval→csp-implemented-with-unsafe-eval`, `cookies-secure-all→cookies-secure-with-httponly-sessions-and-samesite`, `cookies-session-no-secure→cookies-session-without-secure-flag`, `cookies-session-no-httponly→cookies-session-without-httponly-flag`, `cookies-no-secure→cookies-without-secure-flag`, `cookies-no-secure-hsts→cookies-without-secure-flag-but-protected-by-hsts`, `cors-wildcard-critical→cross-origin-resource-sharing-implemented-with-universal-access`, `referrer-private→referrer-policy-private`, `referrer-unsafe→referrer-policy-unsafe`, `hsts-missing→hsts-not-implemented`, `hsts-short→hsts-implemented-max-age-less-than-six-months`, `hsts-preload→hsts-preloaded`, `sri-missing→sri-not-implemented-but-external-scripts-loaded-securely`, `sri-present→sri-implemented-and-external-scripts-loaded-securely`, `xcto-missing→x-content-type-options-not-implemented`, `xcto-invalid→x-content-type-options-header-invalid`, `xfo-present→x-frame-options-sameorigin-or-deny` (or `x-frame-options-implemented-via-csp` when only CSP `frame-ancestors` is set), `xfo-missing→x-frame-options-not-implemented`, `xfo-invalid→x-frame-options-header-invalid`, `corp-same-origin→corp-implemented-with-same-origin` / `corp-implemented-with-same-site`, `corp-invalid→corp-header-invalid`.
- [ ] **Step 4: Update** existing `scoring_test.go` expectations that read descriptions to read IDs; every existing score value must stay the same.
- [ ] **Step 5: Run** `go test ./internal/... ./cmd/` and `go tool nsgo test ./cmd/sscheck-gui/...` — PASS.
- [ ] **Step 6: Commit** `refactor(checker): key score rules by Observatory ID`.

### Task 2: COOP and COEP

**Files:** Modify `internal/checker/scoring.go`, `internal/checker/checker.go` (header analysis); Test `internal/checker/scoring_test.go`.

**Interfaces:** Produces `analyzeCOOP(value string) (id string, issues []string)` and `analyzeCOEP(value string) (id string, issues []string)`.

- [ ] **Step 1: Write failing table tests** `TestCOOPRule`, `TestCOEPRule`: COOP `same-origin`→`coop-implemented-with-same-origin`, `same-origin-allow-popups`, `noopener-allow-popups` → their IDs, `unsafe-none`→`coop-implemented-with-unsafe-none`, `bogus` or two comma-separated values→`coop-header-invalid` with an issue, absent→`coop-not-implemented`; COEP `require-corp`, `credentialless`, `unsafe-none`, `bogus`, absent likewise. Values compare case-insensitively after trimming. Plus `TestCOOPBonusNeedsNinety`: a site otherwise at 100 with COOP same-origin and COEP require-corp scores 120.
- [ ] **Step 2: Run** — FAIL (undefined).
- [ ] **Step 3: Implement**; the issue strings show under the header in the detail panel.
- [ ] **Step 4: Run** `go test ./internal/checker/` — PASS.
- [ ] **Step 5: Commit** `feat(checker): score COOP and COEP as Observatory does`.

### Task 3: CSP rules

**Files:** Modify `internal/checker/checker.go` (`analyzeCSP`, `parseCSPDirectives`), `internal/checker/scoring.go`; Test `internal/checker/scoring_test.go`.

**Interfaces:** Produces `cspRules(csp, reportOnly string) []string` returning the IDs to add (pure).

- [ ] **Step 1: Write failing table test** `TestCSPRules`:
  - no CSP, no report-only → `csp-not-implemented`; only `Content-Security-Policy-Report-Only` → `csp-not-implemented-but-reporting-enabled`;
  - `default-src 'none'; form-action 'self'` → `csp-implemented-with-no-unsafe-default-src-none`; `default-src 'none'` without `form-action` → `csp-implemented-with-no-unsafe`; `default-src 'self'` → `csp-implemented-with-no-unsafe`;
  - `default-src 'self'; script-src 'self' 'unsafe-inline'` → `csp-implemented-with-unsafe-inline` (no bonus);
  - `default-src 'self'; style-src 'self' 'unsafe-inline'` → no rule (style-src only is 0);
  - `default-src 'self'; script-src http://cdn.example` → `csp-implemented-with-insecure-scheme`; `default-src 'self'; img-src http:` → `csp-implemented-with-insecure-scheme-in-passive-content-only`; `default-src 'self'; script-src https:` → the existing overly-broad rule (`csp-implemented-with-unsafe-inline`), not insecure scheme;
  - `default-src 'self'; script-src 'unsafe-eval'` → `csp-implemented-with-unsafe-eval` added beside others;
  - a directive name with characters outside `[a-z0-9-]` or a value with non-ASCII/control characters → `csp-header-invalid` only.
  Passive directives: `img-src`, `media-src` (and `default-src` fallback for them); everything else is active.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement**, reading `Content-Security-Policy-Report-Only` from the response; `applyObservatoryScoring` calls `cspRules` instead of matching issue strings.
- [ ] **Step 4: Run** `go test ./internal/checker/` — PASS.
- [ ] **Step 5: Commit** `feat(checker): CSP bonuses, insecure schemes and invalid headers`.

### Task 4: Cookie rules

**Files:** Modify `internal/checker/checker.go` (`analyzeCookies`, `CookieInfo`), `internal/checker/scoring.go`; Test `internal/checker/scoring_test.go`, `checker_test.go`.

**Interfaces:** `CookieInfo` gains `SameSiteInvalid bool \`json:"samesite_invalid,omitempty"\``, set from the raw `Set-Cookie` lines (the `SameSite` attribute present with a value other than `strict`, `lax`, `none`, any case). Produces `cookieRule(cookies []CookieInfo, hasHSTS bool) string` (one ID, or `""` for none).

- [ ] **Step 1: Write failing table test** `TestCookieRule`, first match wins in this order (Observatory's `cookies.js` order):
  1. any `SameSiteInvalid` → `cookies-samesite-flag-invalid`;
  2. an anti-CSRF cookie (`isCSRFCookie`) without SameSite → `cookies-anticsrf-without-samesite-flag`;
  3. a session cookie without Secure → `cookies-session-without-secure-flag-but-protected-by-hsts` with HSTS, else `cookies-session-without-secure-flag`;
  4. a session cookie without HttpOnly → `cookies-session-without-httponly-flag`;
  5. any cookie without Secure → `cookies-without-secure-flag-but-protected-by-hsts` with HSTS, else `cookies-without-secure-flag`;
  6. all with SameSite → `cookies-secure-with-httponly-sessions-and-samesite`; otherwise `cookies-secure-with-httponly-sessions` (0).
  No cookies → `""`. And `TestSameSiteInvalidFromRawHeader` (httptest server sending `SameSite=Strictt`, `SameSite=`, `samesite=lax`): only the first two are invalid.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement**; cookies are analysed whenever present (scoring already uses them only when `result.Cookies` is filled — keep that).
- [ ] **Step 4: Run** `go test ./internal/checker/` — PASS.
- [ ] **Step 5: Commit** `feat(checker): Observatory cookie rules`.

### Task 5: Referrer, HSTS, CORP and X-Frame-Options details

**Files:** Modify `internal/checker/checker.go` (`analyzeReferrerPolicy`, `analyzeHSTS`, `analyzeCORP`, `analyzeXFrameOptions`), `internal/checker/scoring.go`; Test `internal/checker/scoring_test.go`.

- [ ] **Step 1: Write failing tests** `TestSmallRules` (table):
  - Referrer-Policy whose last non-empty token is not a known policy → `referrer-policy-header-invalid`;
  - HSTS without `max-age` or with a non-numeric one → `hsts-header-invalid`; a site whose final URL is `http://` → `hsts-not-implemented-no-https` (−20) instead of no rule;
  - CORP `same-origin, same-site` (duplicated or comma-separated) → `corp-header-invalid`; `same-site` → `corp-implemented-with-same-site`; `cross-origin` → no rule;
  - X-Frame-Options `ALLOW-FROM https://a.example` → no penalty (`x-frame-options-allow-from-origin`, 0), not `header-invalid`.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement.** Duplicated headers: read `resp.Header.Values(name)` and treat more than one value as a comma-joined value.
- [ ] **Step 4: Run** `go test ./internal/checker/` — PASS.
- [ ] **Step 5: Commit** `feat(checker): invalid Referrer-Policy, HSTS and CORP headers`.

### Task 6: GET by default, with a capped body read

**Files:** Modify `internal/config/config.go` (`Default().Method` → `"GET"`), `cmd/root.go` (the `-m/--method` flag default and help), `internal/checker/checker.go` (body read), `README.md` (options and "HEAD vs GET" notes), `cmd/sscheck-gui/locales/{en,fr}.yaml` if a label or hint names HEAD as the default; Test `internal/config/config_test.go`, `cmd/root_test.go`, `internal/checker/checker_test.go`.

**Interfaces:** Produces `const maxBodyBytes = 2 << 20` and `readHTML(resp *http.Response) string` in checker.go: returns the body only when the response's `Content-Type` media type is `text/html` or `application/xhtml+xml`, reading at most `maxBodyBytes` (`io.LimitReader`); anything past the cap is not read and not analysed.

- [ ] **Step 1: Write failing tests**:
  - `Default().Method == "GET"`; a config file with `method: HEAD` still loads HEAD; with no config file and no `-m`, the CLI scans with GET (httptest server records the method).
  - `TestReadHTML`: an HTML response returns its body; a `application/pdf` response returns `""` without reading the body (the server's handler sees the client close the connection or the test counts bytes written past headers — assert at most `maxBodyBytes` + one buffer were transferred for a 10 MiB HTML body); a 3 MiB HTML body yields exactly `maxBodyBytes` bytes.
  - HEAD still works: `-m HEAD` sends HEAD and its 404/405 fallback to GET is unchanged.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement**; SRI keeps using the GET body (now from `readHTML`).
- [ ] **Step 4: Run** `go test ./internal/... ./cmd/`, `go tool nsgo test ./cmd/sscheck-gui/...` — PASS. Update any GUI test that assumed HEAD as the default.
- [ ] **Step 5: Commit** `feat: scan with GET by default, reading at most 2 MiB of HTML`.

### Task 7: Subresource Integrity with an HTML parser

**Files:** Modify `internal/checker/scoring.go` (replace `scriptRegex`, `integrityRegex`, `analyzeScriptTags`, `isExternalScript`), `go.mod` (x/net direct); Test `internal/checker/scoring_test.go`.

**Interfaces:** Produces `sriRule(htmlContent, pageURL string) string`, parsing with `golang.org/x/net/html` (only `<script src>`; `integrity` attribute non-empty = SRI; external = other origin than `pageURL`; secure = https, or relative on an https page).

- [ ] **Step 1: Write failing table test** `TestSRIRule`: no scripts → `sri-not-implemented-but-no-scripts-loaded`; same-origin scripts only on https → `sri-not-implemented-but-all-scripts-loaded-from-secure-origin`; external https with integrity → `sri-implemented-and-external-scripts-loaded-securely`; all scripts (same-origin and external) with integrity over https → `sri-implemented-and-all-scripts-loaded-securely`; external https without integrity → `sri-not-implemented-but-external-scripts-loaded-securely`; external `http://` with integrity → `sri-implemented-but-external-scripts-not-loaded-securely`; external `http://` without → `sri-not-implemented-and-external-scripts-not-loaded-securely`; an `<script>` inside an HTML comment is ignored; non-HTML body (empty string) → `""`.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement**; `go get golang.org/x/net` keeps its current version (v0.63.0), only moving it to the direct block.
- [ ] **Step 4: Run** `go test ./internal/checker/` and `go mod tidy -diff` (no change beyond the direct move) — PASS.
- [ ] **Step 5: Commit** `feat(checker): Observatory SRI rules with an HTML parser`.

### Task 8: HTTP→HTTPS redirection check

**Files:**
- Create: `internal/checker/redirection.go`, `internal/checker/redirection_test.go`
- Modify: `internal/checker/checker.go` (`Options.RedirectCheck bool`; `Check` calls it), `internal/config/config.go` (`RedirectCheck bool \`yaml:"redirect_check"\``, default `true`, passed in `Options()`), `cmd/root.go` (flag `--no-redirect-check`, help "Skip the HTTP to HTTPS redirection check"), `cmd/sscheck-gui/configscreen.go` (toggle `cfg-redirect-check`), locales en/fr, README options list
- Test: `internal/config/config_test.go`, `cmd/root_test.go`, `cmd/sscheck-gui/configscreen_test.go`

**Interfaces:** Produces `type hop struct{ URL *url.URL; Status int }` and pure `redirectionRule(start *url.URL, hops []hop, err error, certErr bool) string`; `func (c *Checker) checkRedirection(host string) string` follows up to 10 redirects by hand from `http://<host>/` with the checker's timeout and TLS settings.

- [ ] **Step 1: Write failing tests**:
  - `TestRedirectionRule` (table): connection refused / no listener → `redirection-not-needed-no-http`; first response not 3xx → `redirection-missing`; first hop to `https://` same host and final https → `redirection-to-https`; first hop to `http://` then https → `redirection-not-to-https-on-initial-redirection`; never reaches https → `redirection-not-to-https`; first hop to https on another host → `redirection-off-host-from-http`; certificate error on an https hop → `redirection-invalid-cert`. Hosts compare without port.
  - `TestRedirectionCheckIntegration`: httptest HTTP server redirecting to an httptest TLS server (DisableSSL true) → the result's ScoreRules contain no redirection penalty; with a server answering 200 → `redirection-missing` (−20) is recorded.
  - `TestRedirectionSkipped`: `RedirectCheck: false`, or a target with an explicit port → no redirection rule and no extra request (count requests on the server).
  - Config: `Default().RedirectCheck == true`; a YAML file without the key loads `true`; `redirect_check: false` round-trips. CLI: `--no-redirect-check` sets it false over config `true`. GUI: the toggle saves `redirect_check: false`.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement.** The check runs in `Check` after the main request, for targets without an explicit port.
- [ ] **Step 4: Run** `go test ./internal/... ./cmd/`, `go tool nsgo test ./cmd/sscheck-gui/...` — PASS.
- [ ] **Step 5: Commit** `feat: check the HTTP to HTTPS redirection, on by default`.

### Task 9: HSTS preload lookup (opt-in)

**Files:**
- Create: `internal/checker/preload.go`, `internal/checker/preload_test.go`
- Modify: `internal/checker/checker.go` (`Options.HSTSPreloadCheck bool`; unexported `preloadAPI string` on `Checker`, default `https://hstspreload.org/api/v2/status`), `internal/checker/scoring.go`, `internal/config/config.go` (`HSTSPreloadCheck bool \`yaml:"hsts_preload_check"\``, default `false`), `cmd/root.go` (flag `--hsts-preload-check`, help "Check the HSTS preload list (sends each domain to hstspreload.org)"), `cmd/sscheck-gui/configscreen.go` (toggle `cfg-hsts-preload` with a detail line saying domains go to hstspreload.org), locales en/fr, README
- Test: config, cmd and GUI tests as in Task 8

**Interfaces:** Produces `func (c *Checker) preloaded(host string) (bool, error)`: asks for the host, then each parent domain down to two labels; the host counts when its `status` is `"preloaded"`, a parent when its `status` is `"preloaded"` and `include_subdomains` is true. Answers are cached per `Checker` (safe for concurrent workers).

- [ ] **Step 1: Write failing tests** with an httptest server standing in for the API:
  - preloaded host → `hsts-preloaded` granted (site at ≥ 90); not preloaded but `preload` directive present → no bonus; a parent preloaded with `include_subdomains` → bonus for `www.<parent>`; API error or timeout → no bonus, HSTS header issue "preload status unavailable", scan completes within `Timeout`;
  - with the check on and the host preloaded, the redirection rule is `redirection-all-redirects-preloaded` (0) without an http request;
  - with the check off: today's directive bonus, described "HSTS preload directive (not verified)", and no request to the API (count requests);
  - the cache: two targets on the same host → one API request.
  - Config default `false`, absent key loads `false`; CLI flag; GUI toggle saves `hsts_preload_check: true`.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test ./internal/... ./cmd/`, `go tool nsgo test ./cmd/sscheck-gui/...` — PASS.
- [ ] **Step 5: Commit** `feat: optional HSTS preload list lookup`.

### Task 10: Observatory watch tool and weekly workflow

**Files:**
- Create: `tools/observatory-watch/main.go`, `tools/observatory-watch/table.go`, `tools/observatory-watch/table_test.go`, `tools/observatory-watch/testdata/{charts.js,types.js}` (copies of v1.7.2 from the scratchpad `obs/` folder), `.github/workflows/observatory-watch.yaml`

**Interfaces:** Produces `ParseScoreTable(charts, types []byte) (map[string]int, error)` (maps `Expectation.X` in `SCORE_TABLE` to `types.js` string IDs; error if the table is empty or an Expectation has no ID); `type Diff struct{ Added, Removed map[string]int; Changed map[string][2]int }` with `Compare(old, new map[string]int) Diff`, `Empty() bool` and `Markdown(oldVersion, newVersion string) string` (sections "Added", "Removed", "Changed", each a table id | modifier(s); a footer saying sscheck's code is not changed automatically).

- [ ] **Step 1: Write failing tests**: parsing the v1.7.2 fixtures gives the 77 rules of `internal/checker/testdata/observatory-score-table.json` exactly; `Compare` on hand-made maps finds one added, one removed, one changed; `Markdown` contains each ID and both versions; empty diff → `Empty()`.
- [ ] **Step 2: Run** `go test ./tools/...` — FAIL.
- [ ] **Step 3: Implement** `main`: flags `-snapshot` (path), `-tag` (default: latest release tag via `https://api.github.com/repos/mdn/mdn-http-observatory/releases/latest`, `GITHUB_TOKEN` as bearer when set); fetch `https://raw.githubusercontent.com/mdn/mdn-http-observatory/<tag>/src/grader/charts.js` and `src/types.js`; print the Markdown to stdout; exit 0 when equal, 3 when different, 1 on error.
- [ ] **Step 4: Write the workflow**: `schedule: cron "0 6 * * 1"` and `workflow_dispatch`; `permissions: contents: read, issues: write`; `actions/checkout@v4`, `actions/setup-go@v5` with `go-version-file: go.mod`; run the tool into `report.md`; on exit 3, find an open issue titled "Barème Observatory modifié" with `gh issue list --state open --search 'in:title "Barème Observatory modifié"'` and `gh issue edit <n> --body-file report.md`, else `gh issue create --title "Barème Observatory modifié" --body-file report.md`; exit 1 fails the job. Validate with `actionlint` if installed; otherwise say in the report that the workflow is unvalidated until it runs on GitHub.
- [ ] **Step 5: Run** `go test ./tools/...` and `go run ./tools/observatory-watch -snapshot internal/checker/testdata/observatory-score-table.json -tag v1.7.2` — exit 0.
- [ ] **Step 6: Commit** `ci: watch Mozilla Observatory's score table weekly`.

### Task 11: Documentation

**Files:** Modify `README.md` (section "Mozilla Observatory Scoring System": the rule table by Observatory ID with modifiers, the ≥ 90 bonus rule, the two options and the hstspreload.org privacy note, `html-not-parseable` not implemented, the weekly watch), `docs/images/` untouched.

- [ ] **Step 1: Write the failing test** `TestReadmeListsEveryRule` in `internal/checker/rules_test.go`: every `scoreTable` ID with a non-zero modifier appears in `README.md`. Run it — FAIL.
- [ ] **Step 2: Write** the README changes (rule table written by hand) and run the test — PASS.
- [ ] **Step 3: Run** the full checks from Global Constraints.
- [ ] **Step 4: Commit** `docs: document the Observatory v1.7.2 scoring`.

### Task 12: Release the GUI for macOS and Linux

Added 2026-12-13 at the user's request. Decisions: macOS **ad hoc** signing for now (no Apple account; Developer ID can come later without changing the rest); targets **macos_arm64** (DMG) and **linux_x64** (`.deb`, Arch `.pkg.tar.gz`, `.AppImage` + `.zsync`); published **in the same GitHub release** GoReleaser creates for the CLI on a `v*` tag. Windows stays in `nsgo.yaml` but is not released here.

**Files:** Modify `cmd/sscheck-gui/nsgo.yaml` (`linux: { packages: [deb, arch, appimage] }`, `release: { github: statoon54/sscheck }`), `.github/workflows/release.yaml` (new job `gui`), `Makefile` (target `gui-dist`), `README.md` (install section for the desktop app, the Gatekeeper step for an ad hoc signed app: `xattr -d com.apple.quarantine /Applications/sscheck.app` or System Settings › Privacy & Security › Open Anyway; AppImage needs FUSE).

- [ ] **Step 1: Build locally** from `cmd/sscheck-gui`: `go tool nsgo build -target macos_arm64,linux_x64 -version 0.0.0-dev` and list `dist/releases`. Record the file names; check none collides with GoReleaser's assets (`checksums.txt`, the CLI archives from `.goreleaser.yaml` `archives.name_template`). If NSGo writes a file whose name collides (for example a checksum file or `install.sh` that GoReleaser also writes), rename it in the job before upload or leave it out, and say which.
- [ ] **Step 2: Makefile** `gui-dist`: the same build command with `VERSION` from the Makefile's existing version variable; `make gui-dist` must work on a Mac.
- [ ] **Step 3: Workflow job `gui`** in `release.yaml`: `needs: release`, `runs-on: macos-15` (arm64), `permissions: contents: write`; `actions/checkout@v4`, `actions/setup-go@v5` with `go-version-file: go.mod`; run the GUI tests (`go tool nsgo test ./cmd/sscheck-gui/...`); build with `-version ${GITHUB_REF_NAME#v}`; `gh release upload "$GITHUB_REF_NAME" <files> --clobber` with `GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}`. Validate with `actionlint` if installed; otherwise say the job is unvalidated until a tag runs it.
- [ ] **Step 4: README** install section as above, and the `make gui-dist` line in the Makefile help.
- [ ] **Step 5: Run** the local build again, `make gui-dist`, `golangci-lint run ./...` — PASS.
- [ ] **Step 6: Commit** `ci: release the desktop app for macOS and Linux`.
