// Package reporter writes scan reports. JSON is the source of truth (its
// schema is documented in docs/report-schema.md); HTML is a single
// self-contained page for people, rendered from the same ScanReport.
package reporter

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

// Write writes r in format "json" or "html".
func Write(w io.Writer, format string, r models.ScanReport) error {
	switch format {
	case "json":
		return WriteJSON(w, r)
	case "html":
		return WriteHTML(w, r)
	default:
		return fmt.Errorf("unknown report format %q", format)
	}
}

// WriteJSON writes the report as indented JSON followed by a newline. Nil
// slices are written as [] so consumers never have to handle null.
func WriteJSON(w io.Writer, r models.ScanReport) error {
	if r.Scope == nil {
		r.Scope = []string{}
	}
	if r.Hosts == nil {
		r.Hosts = []models.HostSummary{}
	}
	if r.Results == nil {
		r.Results = []models.PortResult{}
	}
	if r.Findings == nil {
		r.Findings = []models.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return fmt.Errorf("write JSON report: %w", err)
	}
	return nil
}
