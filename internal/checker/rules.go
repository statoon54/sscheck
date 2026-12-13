package checker

// rule is one entry of the Mozilla HTTP Observatory score table.
type rule struct {
	Modifier    int
	Description string
}

// scoreTable mirrors SCORE_TABLE of mdn-http-observatory v1.7.2, keyed by
// Observatory expectation ID. Zero-modifier rules are listed too.
var scoreTable = map[string]rule{
	"csp-implemented-with-no-unsafe-default-src-none":                  {10, "CSP implemented with no unsafe sources and default-src 'none'"},
	"csp-implemented-with-no-unsafe":                                   {5, "CSP implemented with no unsafe sources"},
	"csp-implemented-with-unsafe-inline-in-style-src-only":             {0, "CSP implemented with unsafe-inline in style-src only"},
	"csp-implemented-with-insecure-scheme-in-passive-content-only":     {-10, "CSP allows an insecure scheme in passive content only"},
	"csp-implemented-with-unsafe-eval":                                 {-10, "CSP unsafe-eval"},
	"csp-implemented-with-unsafe-inline":                               {-20, "CSP implemented unsafely"},
	"csp-implemented-with-insecure-scheme":                             {-20, "CSP allows an insecure scheme"},
	"csp-header-invalid":                                               {-25, "CSP header invalid"},
	"csp-not-implemented":                                              {-25, "CSP missing"},
	"csp-not-implemented-but-reporting-enabled":                        {-25, "CSP not implemented but reporting enabled"},
	"csp-implemented-but-duplicate-directives":                         {0, "CSP implemented with duplicate directives"},
	"cookies-secure-with-httponly-sessions-and-samesite":               {5, "Cookies secure (bonus)"},
	"cookies-secure-with-httponly-sessions":                            {0, "Cookies secure with HttpOnly sessions"},
	"cookies-not-found":                                                {0, "No cookies found"},
	"cookies-without-secure-flag-but-protected-by-hsts":                {-5, "Cookies without Secure (HSTS enabled)"},
	"cookies-session-without-secure-flag-but-protected-by-hsts":        {-10, "Session cookie without Secure (HSTS enabled)"},
	"cookies-without-secure-flag":                                      {-20, "Cookies without Secure flag"},
	"cookies-samesite-flag-invalid":                                    {-20, "Cookie SameSite flag invalid"},
	"cookies-anticsrf-without-samesite-flag":                           {-20, "Anti-CSRF cookie without SameSite flag"},
	"cookies-session-without-httponly-flag":                            {-30, "Session cookie without HttpOnly"},
	"cookies-session-without-secure-flag":                              {-40, "Session cookie without Secure flag"},
	"cross-origin-resource-sharing-not-implemented":                    {0, "CORS not implemented"},
	"cross-origin-resource-sharing-implemented-with-public-access":     {0, "CORS implemented with public access"},
	"cross-origin-resource-sharing-implemented-with-restricted-access": {0, "CORS implemented with restricted access"},
	"cross-origin-resource-sharing-implemented-with-universal-access":  {-50, "CORS wildcard with credentials"},
	"redirection-all-redirects-preloaded":                              {0, "All redirects preloaded"},
	"redirection-to-https":                                             {0, "Redirects to HTTPS"},
	"redirection-not-needed-no-http":                                   {0, "No redirection needed, no HTTP service"},
	"redirection-off-host-from-http":                                   {-5, "Redirects off-host from HTTP"},
	"redirection-not-to-https-on-initial-redirection":                  {-10, "Initial redirection not to HTTPS"},
	"redirection-not-to-https":                                         {-20, "Redirection not to HTTPS"},
	"redirection-missing":                                              {-20, "Redirection to HTTPS missing"},
	"redirection-invalid-cert":                                         {-20, "Certificate not trusted on the redirect"},
	"referrer-policy-private":                                          {5, "Referrer-Policy private (bonus)"},
	"referrer-policy-not-implemented":                                  {0, "Referrer-Policy not implemented"},
	"referrer-policy-unsafe":                                           {-5, "Referrer-Policy unsafe"},
	"referrer-policy-header-invalid":                                   {-5, "Referrer-Policy invalid"},
	ruleHSTSPreloaded:                                                  {5, "HSTS preload (bonus)"},
	ruleHSTSLongEnough:                                                 {0, "HSTS max-age at least six months"},
	"hsts-implemented-max-age-less-than-six-months":                    {-10, "HSTS max-age too short"},
	"hsts-not-implemented":                                             {-20, "HSTS missing"},
	ruleHSTSInvalid:                                                    {-20, "HSTS header invalid"},
	"hsts-not-implemented-no-https":                                    {-20, "HSTS not implemented, no HTTPS"},
	ruleHSTSInvalidCert:                                                {-20, "Certificate not trusted (HSTS not counted)"},
	"sri-implemented-and-all-scripts-loaded-securely":                  {5, "SRI implemented, all scripts loaded securely"},
	"sri-implemented-and-external-scripts-loaded-securely":             {5, "SRI present (bonus)"},
	"sri-not-implemented-response-not-html":                            {0, "SRI not implemented, response not HTML"},
	"sri-not-implemented-but-no-scripts-loaded":                        {0, "SRI not implemented, no scripts loaded"},
	"sri-not-implemented-but-all-scripts-loaded-from-secure-origin":    {0, "SRI not implemented, all scripts from secure origins"},
	"sri-not-implemented-but-external-scripts-loaded-securely":         {-5, "SRI missing on external scripts"},
	"sri-implemented-but-external-scripts-not-loaded-securely":         {-20, "SRI implemented, external scripts not loaded securely"},
	"sri-not-implemented-and-external-scripts-not-loaded-securely":     {-50, "SRI missing, external scripts not loaded securely"},
	"x-content-type-options-nosniff":                                   {0, "X-Content-Type-Options nosniff"},
	"x-content-type-options-not-implemented":                           {-5, "X-Content-Type-Options missing"},
	"x-content-type-options-header-invalid":                            {-5, "X-Content-Type-Options invalid"},
	"x-frame-options-implemented-via-csp":                              {5, "X-Frame-Options implemented via CSP frame-ancestors (bonus)"},
	"x-frame-options-sameorigin-or-deny":                               {5, "X-Frame-Options present (bonus)"},
	"x-frame-options-allow-from-origin":                                {0, "X-Frame-Options allow-from origin"},
	"x-frame-options-not-implemented":                                  {-20, "X-Frame-Options missing"},
	"x-frame-options-header-invalid":                                   {-20, "X-Frame-Options invalid"},
	"corp-header-invalid":                                              {-5, "CORP invalid"},
	"corp-implemented-with-cross-origin":                               {0, "CORP implemented with cross-origin"},
	"corp-implemented-with-same-origin":                                {10, "CORP same-origin (bonus)"},
	"corp-implemented-with-same-site":                                  {10, "CORP same-site (bonus)"},
	"corp-not-implemented":                                             {0, "CORP not implemented"},
	"coep-implemented-with-require-corp":                               {10, "COEP implemented with require-corp"},
	"coep-implemented-with-credentialless":                             {10, "COEP implemented with credentialless"},
	"coep-implemented-with-unsafe-none":                                {0, "COEP implemented with unsafe-none"},
	"coep-not-implemented":                                             {0, "COEP not implemented"},
	"coep-header-invalid":                                              {-5, "COEP header invalid"},
	"coop-implemented-with-same-origin":                                {10, "COOP implemented with same-origin"},
	"coop-implemented-with-same-origin-allow-popups":                   {10, "COOP implemented with same-origin-allow-popups"},
	"coop-implemented-with-noopener-allow-popups":                      {10, "COOP implemented with noopener-allow-popups"},
	"coop-implemented-with-unsafe-none":                                {0, "COOP implemented with unsafe-none"},
	"coop-not-implemented":                                             {0, "COOP not implemented"},
	"coop-header-invalid":                                              {-5, "COOP header invalid"},
}

// ignoredRules lists the Observatory rules sscheck does not implement, with the reason.
var ignoredRules = map[string]string{
	"html-not-parseable": "Go's HTML parser accepts any document, as jsdom does",
}

// minimumScoreForExtraCredit is the score from which positive modifiers apply.
const minimumScoreForExtraCredit = 90

// scorer accumulates the score rules of one Result.
type scorer struct {
	result  *Result
	bonuses []string
	// notes replace the table's description of a rule for this Result.
	notes map[string]string
}

// describe gives the rule id a description of its own for this Result.
func (s *scorer) describe(id, description string) {
	if s.notes == nil {
		s.notes = map[string]string{}
	}
	s.notes[id] = description
}

func (s *scorer) description(id string) string {
	if d, ok := s.notes[id]; ok {
		return d
	}
	return scoreTable[id].Description
}

// add records a rule by its Observatory ID. Penalties apply at once, bonuses
// wait for finish, zero-modifier rules are ignored. An unknown ID is a
// programming error and panics.
func (s *scorer) add(id string) {
	r, ok := scoreTable[id]
	if !ok {
		panic("checker: unknown score rule " + id)
	}
	switch {
	case r.Modifier < 0:
		s.result.ScoreRules = append(s.result.ScoreRules, ScoreRule{ID: id, Description: s.description(id), Modifier: r.Modifier, Applied: true})
		s.result.Score += r.Modifier
	case r.Modifier > 0:
		s.bonuses = append(s.bonuses, id)
	}
}

// finish clamps the score at 0, then applies the bonuses if the score allows
// extra credit, or records them as not applied.
func (s *scorer) finish() {
	if s.result.Score < 0 {
		s.result.Score = 0
	}
	applied := s.result.Score >= minimumScoreForExtraCredit
	for _, id := range s.bonuses {
		r := scoreTable[id]
		s.result.ScoreRules = append(s.result.ScoreRules, ScoreRule{ID: id, Description: s.description(id), Modifier: r.Modifier, Applied: applied})
		if applied {
			s.result.Score += r.Modifier
		}
	}
	s.bonuses = nil
}
