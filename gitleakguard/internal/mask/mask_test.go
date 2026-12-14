package mask

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestShown(t *testing.T) {
	tests := []struct{ n, want int }{
		{0, 0}, {1, 0}, {7, 0}, // short secrets: nothing shown
		{8, 2}, {11, 2}, {12, 3}, {15, 3},
		{16, 4}, {20, 4}, {40, 4}, {4096, 4}, // never more than 4
	}
	for _, tt := range tests {
		if got := Shown(tt.n); got != tt.want {
			t.Errorf("Shown(%d) = %d, want %d", tt.n, got, tt.want)
		}
	}
}

func TestSecret(t *testing.T) {
	tests := []struct{ in, want string }{
		{"", "****"},
		{"hunter2", "****"},
		{"password", "pa****"},
		{"correcthorse", "cor****"},
		{"AKIAEXAMPLEEXAMPLE12", "AKIA****"},
		{"ghp_" + strings.Repeat("a", 36), "ghp_****"},
		{"ключ-ключ-ключ-ключ", "ключ****"}, // runes, not bytes
		{"\x1b[31mredredredredred", "?[31****"},
	}
	for _, tt := range tests {
		if got := Secret(tt.in); got != tt.want {
			t.Errorf("Secret(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestSecretNeverRevealsMoreThanAQuarter(t *testing.T) {
	for n := range 200 {
		s := strings.Repeat("x", n)
		shown := strings.TrimSuffix(Secret(s), Stars)
		if len(shown)*4 > n {
			t.Fatalf("length %d: %d characters shown", n, len(shown))
		}
		if !strings.HasSuffix(Secret(s), Stars) {
			t.Fatalf("length %d: no stars", n)
		}
	}
}

func TestSecretIsValidUTF8(t *testing.T) {
	for _, s := range []string{"\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8\xf7", "€€€€€€€€€€€€€€€€"} {
		if got := Secret(s); !utf8.ValidString(got) {
			t.Errorf("Secret(%q) = %q is not valid UTF-8", s, got)
		}
	}
}

func TestLine(t *testing.T) {
	secret := "s3cr3t-Value-0123456789" // gitleakguard:allow test value
	line := `db_password = "` + secret + `" # and again: ` + secret
	got := Line(line, secret)
	if strings.Contains(got, secret) {
		t.Fatalf("secret left in %q", got)
	}
	if want := `db_password = "s3cr****" # and again: s3cr****`; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if Line("unchanged", "") != "unchanged" {
		t.Error("empty secret changed the line")
	}
}

func FuzzSecret(f *testing.F) {
	for _, seed := range []string{"", "a", "password123", "AKIAEXAMPLEEXAMPLE12", "\xff\x00\x1b"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := Secret(s)
		if !strings.HasSuffix(got, Stars) {
			t.Fatalf("no stars: %q", got)
		}
		n := utf8.RuneCountInString(s)
		if shown := utf8.RuneCountInString(got) - len(Stars); shown > Shown(n) {
			t.Fatalf("%d runes shown for a %d-rune secret", shown, n)
		}
		if n >= MinLenToShow && len(s) > 4*MaxShown && strings.Contains(got, s) {
			t.Fatalf("whole secret in output: %q", got)
		}
	})
}
