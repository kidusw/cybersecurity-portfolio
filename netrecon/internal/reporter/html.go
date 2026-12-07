package reporter

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

//go:embed report.html.tmpl
var htmlSource string

// htmlTemplate renders the single-file HTML report. html/template escapes
// every value by context, which matters because banners, certificate fields
// and DNS records come from scanned hosts and are untrusted. The page also
// carries a Content-Security-Policy that allows no scripts at all, as a
// second line of defense.
var htmlTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"date":     func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 MST") },
	"day":      func(t time.Time) string { return t.UTC().Format("2006-01-02") },
	"duration": func(a, b time.Time) string { return b.Sub(a).Round(100 * time.Millisecond).String() },
	"latency":  func(d time.Duration) string { return d.Round(10 * time.Microsecond).String() },
	"join":     strings.Join,
	"deref":    func(b *bool) bool { return b != nil && *b },
}).Parse(htmlSource))

// htmlHost groups one target's results for the template.
type htmlHost struct {
	models.HostSummary
	Ports []models.PortResult
}

// htmlView is everything the template needs, computed in Go so the template
// stays simple.
type htmlView struct {
	R             models.ScanReport
	Hosts         []htmlHost
	OpenPorts     int
	Reachable     int
	SeverityCount []severityCount
	DNSHosts      []string
}

type severityCount struct {
	Severity string
	Count    int
}

var severityOrder = []string{models.SeverityHigh, models.SeverityMedium, models.SeverityLow, models.SeverityInfo}

// WriteHTML writes the report as one self-contained HTML file: inline CSS,
// no external assets, no JavaScript.
func WriteHTML(w io.Writer, r models.ScanReport) error {
	v := htmlView{R: r}

	byIP := map[string]int{}
	for _, h := range r.Hosts {
		byIP[h.IP.String()] = len(v.Hosts)
		v.Hosts = append(v.Hosts, htmlHost{HostSummary: h})
		v.OpenPorts += h.Open
		if h.Reachable {
			v.Reachable++
		}
	}
	for _, p := range r.Results {
		if i, ok := byIP[p.IP.String()]; ok {
			v.Hosts[i].Ports = append(v.Hosts[i].Ports, p)
		}
	}

	counts := map[string]int{}
	for _, f := range r.Findings {
		counts[f.Severity]++
	}
	for _, s := range severityOrder {
		if counts[s] > 0 {
			v.SeverityCount = append(v.SeverityCount, severityCount{s, counts[s]})
		}
	}
	// Most severe first; the JSON keeps its own (target, port, ID) order.
	v.R.Findings = slices.Clone(r.Findings)
	slices.SortStableFunc(v.R.Findings, func(a, b models.Finding) int {
		return slices.Index(severityOrder, a.Severity) - slices.Index(severityOrder, b.Severity)
	})

	for h := range r.DNS {
		v.DNSHosts = append(v.DNSHosts, h)
	}
	slices.Sort(v.DNSHosts)

	if err := htmlTemplate.Execute(w, v); err != nil {
		return fmt.Errorf("write HTML report: %w", err)
	}
	return nil
}
