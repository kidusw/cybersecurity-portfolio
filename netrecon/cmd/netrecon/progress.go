package main

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/orchestrator"
)

// progressPrinter redraws one status line on an interactive terminal, at most
// a few times a second. It is only created when stderr is a terminal, so logs
// and CI output stay clean.
type progressPrinter struct {
	w     io.Writer
	start time.Time
	last  time.Time
	shown bool
}

func newProgressPrinter(w io.Writer) *progressPrinter {
	f, ok := w.(*os.File)
	if !ok {
		return nil
	}
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return nil
	}
	return &progressPrinter{w: w, start: time.Now()}
}

// update is called from the orchestrator's collecting goroutine only.
func (p *progressPrinter) update(pr orchestrator.Progress) {
	now := time.Now()
	if pr.Done != pr.Total && now.Sub(p.last) < 250*time.Millisecond {
		return
	}
	p.last = now
	pct := 100
	if pr.Total > 0 {
		pct = pr.Done * 100 / pr.Total
	}
	_, _ = fmt.Fprintf(p.w, "\r  %d/%d probes (%d%%), %d open, %s elapsed   ",
		pr.Done, pr.Total, pct, pr.Open, now.Sub(p.start).Round(time.Second))
	p.shown = true
}

// finish ends the status line so the summary starts on a fresh line.
func (p *progressPrinter) finish() {
	if p.shown {
		_, _ = fmt.Fprintln(p.w)
	}
}
