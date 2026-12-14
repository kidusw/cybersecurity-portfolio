package filter

import (
	"math"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/rules"
)

var (
	format  = &rules.Rule{ID: "github-pat"}
	generic = &rules.Rule{ID: "generic-secret", Generic: true, MinEntropy: 2.0}
)

func TestPlaceholder(t *testing.T) {
	tests := []struct {
		rule   *rules.Rule
		secret string
		want   string // "" means kept
	}{
		{format, "AK" + "IA" + "IOSFODNN7" + "EXAMPLE", `contains "example"`},
		{format, "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY", `contains "example"`},
		{format, "gh" + "p_" + strings.Repeat("x", 36), `one character ('x') is 90% of it`},
		{generic, "********", `one character ('*') is 100% of it`},
		{generic, "<your-api-key>", "a template <...>"},
		{generic, "${VAULT_TOKEN}", "a template ${...}"},
		{generic, "{{ .Values.password }}", "a template {{ ... }}"},
		{generic, "%(db_password)s", "a template %(...)s"},
		{generic, "changeme", `contains "changeme"`},
		{generic, "Change_Me_Now", `contains "change_me"`},
		{generic, "your_password_here", `contains "your_"`},
		{generic, "xoxb-your-token-here", `contains "your-"`},
		{generic, "REDACTED-for-docs", `contains "redacted"`},
		{generic, "password", "a common dummy value"},
		{generic, "P@ssw0rd", "a common dummy value"},
		{generic, "12345678", "a common dummy value"},
		{generic, "abcdefghij", "a keyboard or counting sequence"},
		{generic, "98765432", "a keyboard or counting sequence"},
		{generic, "asdfghjk", "a keyboard or counting sequence"},
		{generic, "ChangeMe2024!", `contains "changeme"`},
		{generic, "CHANGEME", `contains "changeme"`},
		{generic, "my_DUMMY_value", `contains "dummy"`},
		{generic, "q7Rk2dummY9xWv4T", ""}, // random letters spelling a word, mixed case
		{generic, "q7RkPdummy9xWv4T", ""}, // in a run of letters, not at a word start
		{generic, "Lab9Lab9Lab9Lab9", ""}, // a weak password, still a secret
		{generic, "hunter2hunter2", ""},
		// Kept: real-looking values.
		{generic, "Tr0ub4dor&3", ""},
		{generic, "correct-horse-battery-staple", ""},
		{generic, "q7Rk2LmZ9xWv4TnB", ""},
		{generic, "hunter2hunter2", ""},
		{generic, "a<b%sc${d", ""}, // template characters, but no template
		// A format rule does not use the generic word list.
		{format, "gh" + "p_" + "dummy" + strings.Repeat("Qz7", 10) + "a", ""},
	}
	for _, tt := range tests {
		got, drop := Placeholder(Candidate{Rule: tt.rule, Secret: tt.secret})
		if got != tt.want || drop != (tt.want != "") {
			t.Errorf("Placeholder(%q) = %q %v, want %q", tt.secret, got, drop, tt.want)
		}
	}
}

func TestLowEntropy(t *testing.T) {
	tests := []struct {
		secret string
		drop   bool
	}{
		{"aaaabbbb", true},        // 1.00 bits
		{"aabbaabbcc", true},      // 1.52
		{"DErUDDHBDDvU", false},   // 2.45: a random value with repeats
		{"hunter2hunter2", false}, // 2.75
		{"q7Rk2LmZ9xWv4TnB", false},
	}
	for _, tt := range tests {
		if _, drop := LowEntropy(Candidate{Rule: generic, Secret: tt.secret}); drop != tt.drop {
			t.Errorf("LowEntropy(%q) = %v (%.2f bits)", tt.secret, drop, Entropy(tt.secret))
		}
	}
	if _, drop := LowEntropy(Candidate{Rule: format, Secret: "aaaa"}); drop {
		t.Error("a rule without a minimum filtered on entropy")
	}
}

func TestIdentifier(t *testing.T) {
	tests := []struct {
		name, secret, want string
	}{
		{"credential", "credential,", "the value is the variable's own name"},
		{"encodeUserPassword", "encodeUserPassword", "the value is the variable's own name"},
		{"DB_PASSWORD", "db-password", "the value is the variable's own name"},
		{"AWSSecretAccessKey", "aws-secret-access-key", "the value is the variable's own name"},
		{"password", "+strings.Repeat(", "a fragment of code, not a value"},
		{"token", "+ghToken+", "a fragment of code, not a value"},
		// Kept.
		{"token", "getToken(", ""},                       // without the +, a random value could look like this
		{"token", "+q7Rk2LmZ9xWv4TnB/Qa=", ""},           // base64 starting with +
		{"secret_key", "my-super-secret-key", ""},        // a weak secret, not a name
		{"password", "correct-horse-battery-staple", ""}, // a passphrase
		{"api_key", "live-key-9f8e7d6c", ""},             // digits: not a plain name
		{"token", "q7Rk2LmZ9xWv4TnB", ""},
		{"token", "+q7Rk2LmZ9xWv4TnB+", ""}, // base64 with + at both ends
		{"token", "q7Rk(2LmZ9x", ""},        // a parenthesis inside a password
	}
	for _, tt := range tests {
		got, drop := Identifier(Candidate{Rule: generic, Secret: tt.secret, Name: tt.name})
		if got != tt.want || drop != (tt.want != "") {
			t.Errorf("Identifier(%s = %q) = %q, want %q", tt.name, tt.secret, got, tt.want)
		}
	}
	if _, drop := Identifier(Candidate{Rule: format, Secret: "+tok+", Name: "x"}); drop {
		t.Error("identifier filter applied to a format rule")
	}
}

func TestCheckNamesTheFilter(t *testing.T) {
	if got, drop := Check(Candidate{Rule: generic, Secret: "changeme"}); !drop || got != `placeholder: contains "changeme"` {
		t.Errorf("%q", got)
	}
	if got, drop := Check(Candidate{Rule: generic, Secret: "aabbaabbcc"}); !drop || !strings.HasPrefix(got, "entropy: ") {
		t.Errorf("%q", got)
	}
	if _, drop := Check(Candidate{Rule: generic, Secret: "q7Rk2LmZ9xWv4TnB", Name: "token"}); drop { // gitleakguard:allow test value
		t.Error("a real-looking value was filtered")
	}
}

// TestRandomTokensAreNeverFiltered guards against filters that drop real
// secrets: random values in real token formats must pass every filter.
func TestRandomTokensAreNeverFiltered(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	chars := func(set string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = set[r.IntN(len(set))]
		}
		return string(b)
	}
	const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	shapes := []func() string{
		func() string { return "gh" + "p_" + chars(alnum, 36) },
		func() string { return "AK" + "IA" + chars("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16) },
		func() string { return chars(alnum+"+/", 40) },
		func() string { return "xo" + "xb-" + chars("0123456789", 12) + "-" + chars(alnum, 24) },
		func() string { return chars(alnum+"!@#%&*-_", 16) }, // a generated password
		func() string { return chars(alnum, 12) },
		func() string { return chars(alnum+"<>${}()%+/", 20) }, // template and code characters
	}
	for i := range 70000 {
		s := shapes[i%len(shapes)]()
		for _, rule := range []*rules.Rule{format, generic} {
			if reason, drop := Check(Candidate{Rule: rule, Secret: s, Name: "api_token"}); drop {
				t.Fatalf("%s: random value %q filtered: %s", rule.ID, s, reason)
			}
		}
	}
}

func TestHelpers(t *testing.T) {
	for s, want := range map[string]float64{"": 0, "aaaa": 0, "ab": 1, "abcd": 2, "aabb": 1} {
		if got := Entropy(s); math.Abs(got-want) > 1e-9 {
			t.Errorf("Entropy(%q) = %v, want %v", s, got, want)
		}
	}
	if r, share := mostCommon(""); r != 0 || share != 0 {
		t.Error("mostCommon of empty")
	}
	if describe('q') != "a repeated character" || describe('x') != "'x'" {
		t.Error("describe")
	}
	if !HasInlineAllow("x = 1 # gitleakguard:allow") || HasInlineAllow("x = 1 # gitleakguard") {
		t.Error("HasInlineAllow")
	}
	if isSequence("abc") || !isSequence("qwerty") {
		t.Error("isSequence")
	}
	for s, want := range map[string]bool{
		"changeme": true, "x-changeme": true, "TheChangeme": true, "myChangeMe": true, "CHANGEME!": true,
		"aCHANGEME": true, "abcchangeme": false, "ChangeMe": true, "PchangeMe": false, "cHANGEME": false,
		"ChAnGeMe": false, "chAngeme": false,
	} {
		if got := containsWord(s, "changeme"); got != want {
			t.Errorf("containsWord(%q) = %v", s, got)
		}
	}
}
