package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestVersion(t *testing.T) {
	code, out, _ := runCLI(t, "--version")
	if code != exitOK {
		t.Fatalf("exit code %d, want %d", code, exitOK)
	}
	if out != "gitleakguard dev\n" {
		t.Errorf("version output %q", out)
	}
}

func TestHelpNamesTheTool(t *testing.T) {
	code, out, _ := runCLI(t, "--help")
	if code != exitOK || !strings.Contains(out, "masked in every output") {
		t.Fatalf("code %d, help %q", code, out)
	}
}

func TestUnknownFlagIsAUsageError(t *testing.T) {
	code, _, errOut := runCLI(t, "--no-such-flag")
	if code != exitUsage {
		t.Fatalf("exit code %d, want %d", code, exitUsage)
	}
	if !strings.Contains(errOut, "unknown flag") || !strings.Contains(errOut, "--help") {
		t.Errorf("stderr %q", errOut)
	}
}

func TestFindingsAreNotPrintedAsAnError(t *testing.T) {
	var stderr bytes.Buffer
	if got := exitFor(errFindings, &stderr); got != exitFindings || stderr.Len() != 0 {
		t.Errorf("code %d, stderr %q", got, stderr.String())
	}
}

func TestExitCodeMapping(t *testing.T) {
	tests := []struct {
		err  error
		want int
	}{
		{errFindings, exitFindings},
		{fmt.Errorf("scan: %w", errFindings), exitFindings},
		{usageError{errors.New("bad flag")}, exitUsage},
		{context.Canceled, exitInterrupted},
		{errors.New("git failed"), exitScanError},
	}
	for _, tt := range tests {
		t.Run(tt.err.Error(), func(t *testing.T) {
			got := exitFor(tt.err, &bytes.Buffer{})
			if got != tt.want {
				t.Errorf("exit code %d, want %d", got, tt.want)
			}
		})
	}
}
