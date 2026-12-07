package reporter

import (
	"bytes"
	"encoding/json"
	"flag"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

var update = flag.Bool("update", false, "rewrite the golden report file")

// goldenPath is the JSON report every field of the schema appears in. If
// this test fails, the report schema changed: either undo the change, or (for
// an added field) run `go test ./internal/reporter -update`, review the diff
// and update docs/report-schema.md; for a renamed or removed field also bump
// models.SchemaVersion.
var goldenPath = filepath.Join("..", "..", "testdata", "report_golden.json")

// sample returns a report that uses every field, including hostile strings
// that a scanned host could have supplied.
func sample() models.ScanReport {
	start := time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC)
	web := models.Target{Host: "web.lab.test", IP: net.IPv4(172, 28, 0, 10)}
	db := models.Target{Host: "172.28.0.14", IP: net.IPv4(172, 28, 0, 14)}
	match := false
	return models.ScanReport{
		SchemaVersion: models.SchemaVersion,
		Tool:          "netrecon",
		Version:       "v1.0.0",
		StartedAt:     start,
		FinishedAt:    start.Add(2500 * time.Millisecond),
		Interrupted:   true,
		Scope:         []string{"172.28.0.0/24", "web.lab.test"},
		Ports:         "22,443,3306",
		Hosts: []models.HostSummary{
			{Target: web, Reachable: true, Open: 1, Closed: 2},
			{Target: db, Reachable: true, Open: 1, Closed: 1, Filtered: 1},
		},
		Results: []models.PortResult{
			{
				Target: web, Port: 443, State: models.StateOpen, Reason: "syn-ack", Latency: 1500 * time.Microsecond,
				Service: &models.Service{Name: "https", Product: "nginx", Version: "1.27.5",
					Banner: `HTTP/1.1 200 OK | Server: <script>alert("x")</script>`, Confidence: models.ConfidenceHigh},
				TLS: &models.TLSInfo{
					Version: "TLS 1.1", CipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", ServerName: "web.lab.test",
					Subject: "CN=<img src=x onerror=alert(1)>", Issuer: "CN=<img src=x onerror=alert(1)>",
					SANs: []string{"web"}, SerialNumber: "1a2b", SignatureAlgorithm: "SHA256-RSA", PublicKey: "RSA 2048",
					NotBefore: start.AddDate(0, -1, 0), NotAfter: start.AddDate(0, 0, -1),
					SelfSigned: true, Expired: true, Verified: false, VerifyError: "x509: certificate signed by unknown authority",
					HostnameMatch: &match,
				},
			},
			{
				Target: db, Port: 3306, State: models.StateOpen, Reason: "syn-ack", Latency: 800 * time.Microsecond,
				Service: &models.Service{Name: "mysql", Product: "MySQL", Version: "8.4.13", Banner: "8.4.13", Confidence: models.ConfidenceHigh},
			},
		},
		DNS: map[string][]models.DNSRecord{
			"web.lab.test": {
				{Type: "A", Value: "172.28.0.10"},
				{Type: "TXT", Value: `"><script>alert(2)</script>`},
				{Type: "PTR", Name: "172.28.0.10", Value: "web."},
			},
		},
		Findings: []models.Finding{
			{ID: "TLS-EXPIRED", Title: "Certificate has expired", Severity: models.SeverityHigh, Detail: "Expired.", Target: web.String(), Port: 443},
			{ID: "TLS-WEAK-VERSION", Title: "Deprecated TLS version negotiated", Severity: models.SeverityMedium, Detail: "TLS 1.1.", Target: web.String(), Port: 443},
		},
	}
}

func TestJSONMatchesGolden(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(goldenPath, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("JSON report differs from %s: the report schema changed.\ngot:\n%s", goldenPath, buf.String())
	}

	// And it round-trips.
	var back models.ScanReport
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if back.Results[0].TLS.Subject != sample().Results[0].TLS.Subject || *back.Results[0].TLS.HostnameMatch {
		t.Errorf("round trip lost data: %+v", back.Results[0].TLS)
	}
}

func TestJSONEmptyListsAreArrays(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, models.ScanReport{}); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"scope": []`, `"hosts": []`, `"results": []`, `"findings": []`} {
		if !strings.Contains(buf.String(), field) {
			t.Errorf("empty report missing %s:\n%s", field, buf.String())
		}
	}
}

func TestHTMLEscapesUntrustedText(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHTML(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	page := buf.String()

	for _, raw := range []string{`<script>alert`, `<img src=x`, `"><script>`} {
		if strings.Contains(page, raw) {
			t.Errorf("HTML contains unescaped %q", raw)
		}
	}
	if strings.Contains(strings.ToLower(page), "<script") {
		t.Error("HTML contains a <script> element")
	}
	for _, want := range []string{
		`default-src 'none'`,               // CSP: no scripts, no external loads
		`&lt;script&gt;alert(&#34;x&#34;)`, // the banner, escaped
		"Interrupted.",                     // partial-report warning
		"TLS-EXPIRED",
		"web.lab.test (172.28.0.10)",
		"443/tcp",
		"nginx 1.27.5",
		"hostname mismatch",
		"self-signed",
		"MySQL 8.4.13",
		"172.28.0.10 → web.",
		"1 high",
		"1 medium",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
	// Findings are listed most severe first.
	if strings.Index(page, "TLS-EXPIRED") > strings.Index(page, "TLS-WEAK-VERSION") {
		t.Error("high finding is not listed before medium")
	}
}

func TestHTMLNoExternalResources(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHTML(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"http://", "https://", "<link", "<img", "url("} {
		if strings.Contains(buf.String(), bad) {
			t.Errorf("HTML is not self-contained: contains %q", bad)
		}
	}
}

func TestHTMLEmptyReport(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHTML(&buf, models.ScanReport{Tool: "netrecon"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "No findings.") || !strings.Contains(buf.String(), "No hosts.") {
		t.Errorf("empty report not rendered sensibly:\n%s", buf.String())
	}
}

func TestWriteUnknownFormat(t *testing.T) {
	if err := Write(&bytes.Buffer{}, "pdf", sample()); err == nil {
		t.Error("want an error for an unknown format")
	}
}
