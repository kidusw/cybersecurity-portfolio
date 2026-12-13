package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/corpus"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/detect"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/rules"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/source"
)

func detector(t *testing.T) *detect.Detector {
	t.Helper()
	rs, err := rules.Compile(rules.Builtin())
	if err != nil {
		t.Fatal(err)
	}
	return detect.New(rs)
}

func TestDirFindsTheCorpusInAnyWorkerCount(t *testing.T) {
	root := t.TempDir()
	c := corpus.Default()
	if err := c.Write(root); err != nil {
		t.Fatal(err)
	}
	// Plus a binary file, which is skipped and not counted as scanned.
	if err := os.WriteFile(filepath.Join(root, "logo.png"), []byte("\x89PNG\x00\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	var first []string
	for _, workers := range []int{1, 3, 0} {
		res, err := Dir(context.Background(), root, detector(t), Options{Workers: workers, Source: source.Options{NoGit: true}})
		if err != nil {
			t.Fatal(err)
		}
		if res.Stats.Files != len(c.Files) || res.Stats.Skipped[source.SkipBinary] != 1 {
			t.Errorf("workers %d: stats %+v", workers, res.Stats)
		}
		var got []string
		for _, f := range res.Findings {
			got = append(got, f.Fingerprint)
		}
		if len(got) < len(c.Secrets) {
			t.Errorf("workers %d: %d findings for %d secrets", workers, len(got), len(c.Secrets))
		}
		if first == nil {
			first = got
		} else if len(got) != len(first) || got[0] != first[0] || got[len(got)-1] != first[len(first)-1] {
			t.Errorf("workers %d: order differs", workers)
		}
	}
}

func TestDirErrors(t *testing.T) {
	if _, err := Dir(context.Background(), filepath.Join(t.TempDir(), "missing"), detector(t), Options{}); err == nil {
		t.Error("missing root accepted")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Dir(ctx, root, detector(t), Options{Source: source.Options{NoGit: true}}); err == nil {
		t.Error("cancelled scan succeeded")
	}
	res, err := Dir(context.Background(), t.TempDir(), detector(t), Options{Source: source.Options{NoGit: true}})
	if err != nil || res.Stats.Files != 0 || len(res.Findings) != 0 {
		t.Errorf("empty dir: %+v %v", res, err)
	}
}
