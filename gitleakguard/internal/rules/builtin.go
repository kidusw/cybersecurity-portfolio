package rules

import "github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"

// Shared pattern pieces. RE2 has no lookaround, so a token's end is checked
// by matching one following character that cannot be part of it (or the end
// of the text); that character is outside the secret group.
const (
	endAlnum     = `(?:[^A-Za-z0-9]|$)`
	endAlnumDash = `(?:[^A-Za-z0-9_-]|$)`
	endBase64    = `(?:[^A-Za-z0-9/+=]|$)`
	// keyName is an assignment target that says the value is a secret.
	secretWords = `passw(?:or)?d|pwd|secret|token|api[_.-]?key|apikey|access[_.-]?key|auth[_.-]?key|` +
		`private[_.-]?key|client[_.-]?secret|credentials?`
)

// Builtin returns the built-in rules, format rules first and the generic
// rule last. Each call returns a fresh copy.
func Builtin() []Rule {
	return []Rule{
		{
			ID:          "aws-access-key-id",
			Description: "AWS access key ID",
			Severity:    models.High,
			Pattern:     `\b(?P<secret>(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b`,
			Keywords:    []string{"akia", "asia", "abia", "acca"},
			Tags:        []string{"aws", "cloud"},
		},
		{
			ID:          "aws-secret-access-key",
			Description: "AWS secret access key",
			Severity:    models.Critical,
			Pattern: `(?i)aws[_.-]?secret[_.-]?(?:access[_.-]?)?key["']?\s*(?::=|=>|[:=])\s*["']?` +
				`(?P<secret>[A-Za-z0-9/+]{40})` + endBase64,
			Keywords: []string{"aws"},
			Tags:     []string{"aws", "cloud"},
		},
		{
			ID:          "github-pat",
			Description: "GitHub token (personal access, OAuth, app or refresh)",
			Severity:    models.Critical,
			Pattern:     `\b(?P<secret>gh[pousr]_[A-Za-z0-9]{36})\b`,
			Keywords:    []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"},
			Tags:        []string{"github", "vcs"},
		},
		{
			ID:          "github-fine-grained-pat",
			Description: "GitHub fine-grained personal access token",
			Severity:    models.Critical,
			Pattern:     `\b(?P<secret>github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b`,
			Keywords:    []string{"github_pat_"},
			Tags:        []string{"github", "vcs"},
		},
		{
			ID:          "gitlab-pat",
			Description: "GitLab personal access token",
			Severity:    models.Critical,
			Pattern:     `\b(?P<secret>glpat-[A-Za-z0-9_-]{20})` + endAlnumDash,
			Keywords:    []string{"glpat-"},
			Tags:        []string{"gitlab", "vcs"},
		},
		{
			ID:          "slack-token",
			Description: "Slack token (bot, user, app or refresh)",
			Severity:    models.High,
			Pattern:     `\b(?P<secret>xox[abeoprs]-[0-9]{10,13}-[0-9]{10,13}(?:-[0-9]{10,13})?-[A-Za-z0-9]{24,34})\b`,
			Keywords:    []string{"xoxa-", "xoxb-", "xoxe-", "xoxo-", "xoxp-", "xoxr-", "xoxs-"},
			Tags:        []string{"slack", "chat"},
		},
		{
			ID:          "slack-webhook",
			Description: "Slack incoming webhook URL",
			Severity:    models.Medium,
			Pattern:     `(?P<secret>https://hooks\.slack\.com/(?:services|workflows)/T[A-Z0-9]{8,12}/[AB][A-Z0-9]{8,12}/[A-Za-z0-9]{24,32})` + endAlnum,
			Keywords:    []string{"hooks.slack.com"},
			Tags:        []string{"slack", "chat"},
		},
		{
			ID:          "stripe-secret-key",
			Description: "Stripe live secret or restricted key",
			Severity:    models.Critical,
			Pattern:     `\b(?P<secret>(?:sk|rk)_live_[A-Za-z0-9]{24,99})\b`,
			Keywords:    []string{"sk_live_", "rk_live_"},
			Tags:        []string{"stripe", "payments"},
		},
		{
			ID:          "google-api-key",
			Description: "Google API key",
			Severity:    models.Medium,
			Pattern:     `\b(?P<secret>AIza[A-Za-z0-9_-]{35})` + endAlnumDash,
			Keywords:    []string{"aiza"},
			Tags:        []string{"google", "cloud"},
		},
		{
			ID:          "private-key",
			Description: "Private key (PEM, OpenSSH or PuTTY)",
			Severity:    models.Critical,
			// The secret is the key body, not the BEGIN line every key shares.
			Pattern: `-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----\r?\n` +
				`(?:[A-Za-z-]+: [^\r\n]*\r?\n)*\r?\n?` + // PEM headers (Proc-Type, DEK-Info)
				`(?P<secret>[A-Za-z0-9+/=\r\n]{40,}?)\r?\n` +
				`-----END (?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----` +
				`|PuTTY-User-Key-File-[23]: [^\r\n]+\r?\n(?:[A-Za-z-]+: [^\r\n]*\r?\n(?:[A-Za-z0-9+/=]+\r?\n)*?)*?` +
				`Private-Lines: [0-9]+\r?\n(?P<secret>(?:[A-Za-z0-9+/=]+\r?\n)*[A-Za-z0-9+/=]+)`,
			Keywords:  []string{"-----begin", "putty-user-key-file-"},
			MultiLine: true,
			Tags:      []string{"key", "crypto"},
		},
		{
			ID:          "jwt",
			Description: "JSON Web Token",
			Severity:    models.Medium,
			Pattern:     `\b(?P<secret>eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,})` + endAlnumDash,
			Keywords:    []string{"eyj"},
			Tags:        []string{"token"},
		},
		{
			ID:          "connection-string",
			Description: "Password in a connection URL",
			Severity:    models.High,
			Pattern: `(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|` +
				`s?ftp|smtps?|ldaps?)://[^\s:@/"'<>]*:(?P<secret>[^\s@/"'<>${}][^\s@/"'<>]*)@[^\s"'<>]+`,
			Keywords: []string{"://"},
			Generic:  true,
			Tags:     []string{"database", "password"},
		},
		{
			ID:          "generic-secret",
			Description: "Secret assigned to a password, token or key variable",
			Severity:    models.Medium,
			// NAME = "value", NAME: 'value', or an unquoted value that is the
			// rest of the line (env files, YAML). The name must say secret;
			// the value must not look like a reference ($VAR, <...>, {{ }}),
			// and an unquoted value cannot contain brackets (a call, an index).
			Pattern: `(?im)(?:^|[\s,;{(:])["']?(?P<name>[A-Za-z0-9_.-]*(?:` + secretWords + `)[A-Za-z0-9_.-]*)["']?` +
				`\s*(?::=|=>|[:=])[ \t]*` +
				`(?:"(?P<secret>[^"\s$<{][^"\s]{7,199})"` +
				`|'(?P<secret>[^'\s$<{][^'\s]{7,199})'` +
				`|(?P<secret>[^\s"'$<{()\[\]][^\s"'()\[\]]{7,199})[ \t]*(?:[#;].*)?\r?$)`,
			Keywords:   []string{"passw", "pwd", "secret", "token", "key", "credential"},
			Generic:    true,
			MinEntropy: 2.0,
			Tags:       []string{"password", "generic"},
		},
	}
}
