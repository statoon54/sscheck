package ui

import (
	"strings"
	"testing"

	"github.com/statoon54/sscheck/internal/checker"
)

func TestRenderResultsShowsCertificateWarning(t *testing.T) {
	m := NewModel([]string{"https://example.com"}, &checker.Options{})
	m.results = []*checker.Result{{
		Target: "https://example.com", EffectiveURL: "https://example.com/",
		CertificateError: "x509: certificate has expired",
	}}
	out := m.renderResults()
	if !strings.Contains(out, "Certificate not trusted, scanned without verification: x509: certificate has expired") {
		t.Errorf("no certificate warning in:\n%s", out)
	}
	m.results[0].CertificateError = ""
	if strings.Contains(m.renderResults(), "Certificate not trusted") {
		t.Error("certificate warning without a certificate error")
	}
}
