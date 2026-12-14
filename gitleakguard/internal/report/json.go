package report

import (
	"encoding/json"
	"io"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"
)

// JSON writes the report as indented JSON (docs/report.schema.json).
func JSON(w io.Writer, rep models.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(rep)
}
