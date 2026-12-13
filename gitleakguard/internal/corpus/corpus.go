// Package corpus generates the test corpus: files containing credential-shaped
// values that a scanner must find, and look-alikes it must not.
//
// Nothing secret-shaped is committed to the repository. Values are built at
// test time from parts and a seeded random source, so they are random (no
// real account has them), the repository does not trip GitHub push
// protection or other scanners, and GitLeakGuard can scan its own repository
// in CI without flagging its tests (docs/design.md, Test corpus).
package corpus

import (
	"encoding/base64"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Rule IDs the corpus expects. They are the built-in rule IDs of milestone 2.
const (
	AWSAccessKeyID      = "aws-access-key-id"
	AWSSecretAccessKey  = "aws-secret-access-key" //nolint:gosec // G101: a rule ID, not a credential
	GitHubPAT           = "github-pat"
	GitHubFineGrained   = "github-fine-grained-pat"
	GitLabPAT           = "gitlab-pat"
	SlackToken          = "slack-token"
	SlackWebhook        = "slack-webhook"
	StripeSecretKey     = "stripe-secret-key"
	GoogleAPIKey        = "google-api-key"
	PrivateKey          = "private-key"
	JWT                 = "jwt"
	ConnectionString    = "connection-string"
	GenericSecret       = "generic-secret"
	defaultSeed         = 20261211
	upper               = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	lower               = "abcdefghijklmnopqrstuvwxyz"
	digits              = "0123456789"
	alnum               = upper + lower + digits
	base32Upper         = upper + "234567"
	base64Chars         = alnum + "+/"
	base64URLChars      = alnum + "-_"
	hexChars            = "0123456789abcdef"
	privateKeyBodyLines = 12
)

// Secret is a credential the scanner must report.
type Secret struct {
	RuleID string
	Path   string // relative, forward slashes
	Line   int    // 1-based line where the secret starts
	Value  string // the full generated value (tests only: never printed)
}

// LookAlike is text that resembles a credential but is not one.
type LookAlike struct {
	Path string
	Line int
	Why  string
	// Filter names the false-positive filter that must reject it; empty
	// means the rule patterns themselves must not match it.
	Filter string
}

// FilterPlaceholder marks look-alikes that match a rule's pattern and are
// rejected by placeholder detection (milestone 5).
const FilterPlaceholder = "placeholder"

// Corpus is a generated set of files with their expected findings.
type Corpus struct {
	Files      map[string]string // path -> content
	Secrets    []Secret
	LookAlikes []LookAlike
}

// Generate builds the corpus. The same seed always gives the same corpus.
func Generate(seed uint64) Corpus {
	// G404: a seeded, reproducible generator is the point; these are test
	// values, not keys anyone uses.
	g := &gen{r: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))} //nolint:gosec // see above
	c := Corpus{Files: map[string]string{}}
	g.c = &c
	g.dotenv()
	g.settingsYAML()
	g.appPy()
	g.mainGo()
	g.pipeline()
	g.compose()
	g.privateKeys()
	g.readme()
	g.indexHTML()
	return c
}

// Default is the corpus every test uses.
func Default() Corpus { return Generate(defaultSeed) }

// Write writes the corpus files under dir.
func (c Corpus) Write(dir string) error {
	for _, p := range c.Paths() {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(full, []byte(c.Files[p]), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// Paths returns the file paths, sorted.
func (c Corpus) Paths() []string {
	paths := make([]string, 0, len(c.Files))
	for p := range c.Files {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	return paths
}

// RuleIDs returns every rule ID with at least one secret in the corpus.
func (c Corpus) RuleIDs() []string {
	var ids []string
	for _, s := range c.Secrets {
		if !slices.Contains(ids, s.RuleID) {
			ids = append(ids, s.RuleID)
		}
	}
	slices.Sort(ids)
	return ids
}

type gen struct {
	r *rand.Rand
	c *Corpus
}

func (g *gen) chars(set string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = set[g.r.IntN(len(set))]
	}
	return string(b)
}

// file collects the lines of one corpus file and records expectations.
type file struct {
	g     *gen
	path  string
	lines []string
}

func (g *gen) file(path string) *file { return &file{g: g, path: path} }

func (f *file) text(lines ...string) { f.lines = append(f.lines, lines...) }

func (f *file) secret(ruleID, before, value, after string) {
	f.lines = append(f.lines, before+value+after)
	f.g.c.Secrets = append(f.g.c.Secrets, Secret{RuleID: ruleID, Path: f.path, Line: len(f.lines), Value: value})
}

// key records a multi-line key: header lines, the secret body (whose first
// line is the finding's line), then trailer lines.
func (f *file) key(ruleID string, header []string, body string, trailer ...string) {
	f.lines = append(f.lines, header...)
	f.g.c.Secrets = append(f.g.c.Secrets, Secret{RuleID: ruleID, Path: f.path, Line: len(f.lines) + 1, Value: body})
	f.lines = append(f.lines, strings.Split(body, "\n")...)
	f.lines = append(f.lines, trailer...)
}

func (f *file) lookAlike(why string, lines ...string) { f.filtered("", why, lines...) }

func (f *file) placeholder(why string, lines ...string) { f.filtered(FilterPlaceholder, why, lines...) }

func (f *file) filtered(filter, why string, lines ...string) {
	f.g.c.LookAlikes = append(f.g.c.LookAlikes, LookAlike{Path: f.path, Line: len(f.lines) + 1, Why: why, Filter: filter})
	f.lines = append(f.lines, lines...)
}

func (f *file) done() { f.g.c.Files[f.path] = strings.Join(f.lines, "\n") + "\n" }

// --- credential shapes ----------------------------------------------------------------

// AWS access key IDs are "AKIA" plus 16 characters of the base32 alphabet.
func (g *gen) awsKeyID() string { return "AK" + "IA" + g.chars(base32Upper, 16) }

func (g *gen) awsSecret() string { return g.chars(base64Chars, 40) }

// GitHubChecksum is the 6-character base62 CRC32 that ends a classic GitHub
// token. Generated tokens get a deliberately wrong one, so no scanner that
// validates checksums could treat them as live.
func GitHubChecksum(body string) string {
	const base62 = digits + upper + lower
	n := crc32.ChecksumIEEE([]byte(body))
	out := make([]byte, 6)
	for i := 5; i >= 0; i-- {
		out[i] = base62[n%62]
		n /= 62
	}
	return string(out)
}

func (g *gen) githubPAT() string {
	random := g.chars(alnum, 30)
	body := "gh" + "p_" + random
	// Whether or not the prefix is part of the checksummed text, the six
	// characters appended here match neither variant.
	for {
		sum := g.chars(alnum, 6)
		if sum != GitHubChecksum(body) && sum != GitHubChecksum(random) {
			return body + sum
		}
	}
}

func (g *gen) githubFineGrained() string {
	return "github" + "_pat_" + g.chars(alnum, 22) + "_" + g.chars(alnum, 59)
}

func (g *gen) gitlabPAT() string { return "gl" + "pat-" + g.chars(alnum+"-_", 20) }

func (g *gen) slackBot() string {
	return "xo" + "xb-" + g.chars(digits, 12) + "-" + g.chars(digits, 13) + "-" + g.chars(alnum, 24)
}

func (g *gen) slackWebhook() string {
	return "https://hooks.slack" + ".com/services/T" + g.chars(upper+digits, 8) + "/B" +
		g.chars(upper+digits, 10) + "/" + g.chars(alnum, 24)
}

func (g *gen) stripe() string { return "sk_" + "live_" + g.chars(alnum, 24) }

func (g *gen) googleAPIKey() string { return "AI" + "za" + g.chars(alnum+"-_", 35) }

func (g *gen) jwt() string {
	enc := base64.RawURLEncoding
	header := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload := enc.EncodeToString([]byte(fmt.Sprintf(`{"sub":"%s","name":"Test User","iat":1767225600}`, g.chars(digits, 10))))
	return header + "." + payload + "." + g.chars(base64URLChars, 43)
}

func (g *gen) password(n int) string {
	// Mixed classes, as a generated password would have; no placeholder words.
	return g.chars(lower, n/2) + g.chars(upper, n/4) + g.chars(digits, n-n/2-n/4-1) + "!"
}

// pemBody is the base64 body of a generated PEM private key.
func (g *gen) pemBody() string {
	var lines []string
	for range privateKeyBodyLines {
		lines = append(lines, g.chars(base64Chars, 64))
	}
	return strings.Join(append(lines, g.chars(base64Chars, 24)+"=="), "\n")
}

// --- files ----------------------------------------------------------------------------

func (g *gen) dotenv() {
	f := g.file(".env")
	f.text("# Local settings", "APP_ENV=development", "PORT=8080")
	f.secret(AWSAccessKeyID, "AWS_ACCESS_KEY_ID=", g.awsKeyID(), "")
	f.secret(AWSSecretAccessKey, "AWS_SECRET_ACCESS_KEY=", g.awsSecret(), "")
	f.secret(GenericSecret, "DB_PASSWORD=", g.password(20), "")
	f.lookAlike("an empty value", "SMTP_PASSWORD=")
	f.lookAlike("a reference to another variable", "API_TOKEN=${VAULT_API_TOKEN}")
	f.done()
}

func (g *gen) settingsYAML() {
	f := g.file("config/settings.yaml")
	f.text("app:", "  name: inventory", "  debug: false", "notifications:")
	f.secret(SlackWebhook, "  slack_webhook: ", g.slackWebhook(), "")
	f.text("maps:")
	f.secret(GoogleAPIKey, "  api_key: ", g.googleAPIKey(), "")
	f.text("mail:", "  host: smtp.example.test")
	f.placeholder("a placeholder", "  password: changeme")
	f.lookAlike("a placeholder in angle brackets", "  api_key: <your-api-key>")
	f.placeholder("a masked value", `  token: "********"`)
	f.done()
}

func (g *gen) appPy() {
	f := g.file("src/app.py")
	f.text("import os", "", "from client import Client", "")
	f.secret(GitHubPAT, `GITHUB_TOKEN = "`, g.githubPAT(), `"`)
	f.lookAlike("read from the environment", `DB_PASSWORD = os.environ["DB_PASSWORD"]`)
	f.secret(ConnectionString, `DATABASE_URL = "postgres://app_user:`, g.password(18),
		`@db.internal.example.test:5432/inventory"`)
	f.secret(JWT, `SERVICE_JWT = "`, g.jwt(), `"`)
	f.lookAlike("a header name, not a value", `CSRF_HEADER = "X-CSRF-Token"`)
	f.lookAlike("a token type", `TOKEN_TYPE = "Bearer"`)
	f.text("", "def main():", "    Client(os.environ.get(\"API_URL\")).run()")
	f.done()
}

func (g *gen) mainGo() {
	f := g.file("cmd/server/main.go")
	f.text("package main", "", "const (")
	f.secret(GitLabPAT, `	gitlabToken = "`, g.gitlabPAT(), `"`)
	f.secret(StripeSecretKey, `	stripeKey   = "`, g.stripe(), `"`)
	f.lookAlike("a UUID", `	requestID   = "`+g.uuid()+`"`)
	f.lookAlike("a commit hash", `	buildCommit = "`+g.chars(hexChars, 40)+`"`)
	f.lookAlike("the name of a secret, not its value", `	stripeEnv   = "STRIPE_SECRET_KEY"`)
	f.text(")", "", "func main() {}")
	f.done()
}

func (g *gen) pipeline() {
	f := g.file("ci/pipeline.yml")
	f.text("steps:", "  - name: notify", "    env:")
	f.secret(SlackToken, "      SLACK_BOT_TOKEN: ", g.slackBot(), "")
	f.secret(GitHubFineGrained, "      GH_TOKEN: ", g.githubFineGrained(), "")
	f.lookAlike("a CI secret reference", "      NPM_TOKEN: ${{ secrets.NPM_TOKEN }}")
	f.done()
}

func (g *gen) compose() {
	f := g.file("docker-compose.yml")
	f.text("services:", "  api:", "    environment:")
	f.secret(ConnectionString, "      MONGO_URL: mongodb+srv://admin:", g.password(16),
		"@cluster0.example.test/app")
	f.lookAlike("a template variable as the password",
		"      PG_URL: postgres://app:${POSTGRES_PASSWORD}@db:5432/app")
	f.lookAlike("a connection string without a password", "      REDIS_URL: redis://cache:6379/0")
	f.done()
}

func (g *gen) privateKeys() {
	pem := func(kind string) (string, string) {
		return "-----BEGIN " + kind + "PRIVATE " + "KEY-----", "-----END " + kind + "PRIVATE " + "KEY-----"
	}
	f := g.file("deploy/id_rsa")
	begin, end := pem("RSA ")
	f.key(PrivateKey, []string{begin}, g.pemBody(), end)
	f.done()
	f = g.file("deploy/id_ed25519")
	begin, end = pem("OPENSSH ")
	f.key(PrivateKey, []string{begin}, g.pemBody(), end)
	f.done()
	f = g.file("deploy/legacy.pem")
	begin, end = pem("")
	f.key(PrivateKey, []string{begin}, g.pemBody(), end)
	f.done()
	f = g.file("deploy/putty.ppk")
	f.key(PrivateKey, []string{
		"PuTTY-User-Key-File-3: ssh-ed25519",
		"Encryption: none",
		"Comment: deploy@example.test",
		"Public-Lines: 2",
		g.chars(base64Chars, 64),
		g.chars(base64Chars, 4) + "==",
		"Private-Lines: 1",
	}, g.chars(base64Chars, 44), "Private-MAC: "+g.chars(hexChars, 64))
	f.done()
	f = g.file("deploy/server.pub.pem")
	f.lookAlike("a public key", "-----BEGIN PUBLIC KEY-----", g.chars(base64Chars, 64), "-----END PUBLIC KEY-----")
	f.lookAlike("a certificate", "-----BEGIN CERTIFICATE-----", g.chars(base64Chars, 64), "-----END CERTIFICATE-----")
	f.done()
}

func (g *gen) readme() {
	f := g.file("README.md")
	f.text("# Inventory service", "", "Configure credentials in `.env`, for example:", "", "```")
	// AWS's own documentation example key: public, and a placeholder by design.
	f.placeholder("AWS's documentation example key ID", "AWS_ACCESS_KEY_ID="+"AKIA"+"IOSFODNN7"+"EXAMPLE")
	f.placeholder("AWS's documentation example secret", "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCY"+"EXAMPLEKEY")
	f.placeholder("a placeholder GitHub token", "GITHUB_TOKEN=ghp_"+strings.Repeat("x", 36))
	f.placeholder("a placeholder Slack token", "SLACK_BOT_TOKEN=xoxb-your-token-here")
	f.placeholder("a placeholder password", "DB_PASSWORD=your_password_here")
	f.text("```")
	f.done()
}

func (g *gen) indexHTML() {
	f := g.file("web/index.html")
	f.text("<!DOCTYPE html>", "<html><body>")
	f.lookAlike("base64 image data", `<img alt="logo" src="data:image/png;base64,iVBORw0KGgo`+g.chars(base64Chars, 120)+`">`)
	f.text("</body></html>")
	f.done()
}

func (g *gen) uuid() string {
	h := g.chars(hexChars, 32)
	return h[:8] + "-" + h[8:12] + "-4" + h[13:16] + "-a" + h[17:20] + "-" + h[20:]
}
