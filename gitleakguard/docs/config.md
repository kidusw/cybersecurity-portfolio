# Configuration

GitLeakGuard reads `.gitleakguard.yml` (or `.gitleakguard.yaml`) from the directory being scanned (for a single file, from that file's directory), or the file given with `--config`. `--no-config` ignores it. Without a file, the built-in rules run with no allowlist.

```yaml
version: 1            # optional; 1 is the only version

rules:                # custom rules, added to the built-in ones
  - id: acme-api-key          # lowercase letters, digits, dashes; not a built-in ID
    description: ACME API key
    severity: high            # critical, high, medium or low
    pattern: '\bacme_(?P<secret>[a-z0-9]{32})\b'
    keywords: [acme_]         # at least one literal; matched case-insensitively
    generic: false            # true: human-chosen values (see below)
    multiline: false          # true: the pattern may span lines
    tags: [vendor]

disable: [jwt]        # built-in rules to turn off

override:             # change a built-in rule's severity or description
  generic-secret:
    severity: low

allow:                # findings to wave through, each with a reason
  - reason: lab site with a deliberately weak password
    paths: ["lab/"]
    rules: [generic-secret]
  - reason: rotated on 2026-12-01, see ticket SEC-114
    fingerprints: ["github-pat:src/app.py:3f9a0c1d2b4e5f60"]
```

## Validation

The file is checked strictly, and a mistake stops the scan with exit code 2 and a message naming where it is (`rules[2] (acme-api-key).severity: ...`, `allow[1].reason: required ...`). A typo in a security tool's settings should not silently fall back to defaults. Errors are:

- unknown keys at any level (`regex:` instead of `pattern:`), duplicate keys, wrong types;
- an unknown `version`, severity or rule ID in `disable`, `override` or `allow[].rules`;
- an override of a disabled rule, a custom rule reusing a built-in ID, the same ID twice;
- an invalid regex, a pattern without a `(?P<secret>...)` group, a rule without keywords;
- an allow entry without `reason`, or with none of `paths`, `secrets`, `fingerprints` (to turn a rule off everywhere, use `disable`).

All errors in the file are reported together.

## Custom rules

Patterns use Go's regular expression syntax (RE2). It has no backreferences or lookaround, and matching takes time linear in the input, so a custom rule cannot hang a scan on a crafted file. The secret is the group named `secret`; several alternatives may be named `secret` (for example quoted and unquoted forms) and the first that took part is used. Only the secret is masked, fingerprinted and measured for entropy; the rest of the match is context.

The regex runs only on lines that contain one of the `keywords`, so keywords must be literal text that every match contains. A `multiline` rule runs over the whole file instead, if a keyword appears anywhere.

`entropy: 3.0` sets a minimum Shannon entropy for the secret, in bits per character (0 to 8; random base64 is about 5.5, `aaaabbbb` is 1.0). Values below it are filtered as not secrets. Leave it out for values with a fixed format; set it when a pattern also matches repetitive non-secrets.

`generic: true` is for values a person may have chosen, such as passwords. Such findings are fingerprinted by line instead of by a hash of the value (a weak password's hash can be confirmed by guessing), and they give way to a non-generic rule that matched overlapping text. Custom rules run before the built-in generic rules.

## Allowlists

An entry allows a finding when every condition it sets matches:

| Key | Matches when |
|---|---|
| `paths` | the file, or a directory above it, matches one of these gitignore-style globs, relative to the scan root (`lab/`, `**/*.md`, `/docs/examples/`) |
| `rules` | the finding's rule is one of these IDs (only together with another condition) |
| `secrets` | one of these regexes matches the full secret |
| `fingerprints` | the finding's fingerprint is one of these (shown in JSON and SARIF output) |

Allowed findings are counted in the summary (`2 allowed`), do not affect the exit code, and are listed with their reason by `--report-allowed`.

For a single known value, such as a test fixture, an inline comment is simpler than an entry: a match is allowed when a line it spans contains `gitleakguard:allow`, in any comment syntax. Add the reason after it. In history scans the comment counts only in the commits that have it; for a value committed before the comment was added, use a `fingerprints` entry.

Prefer `fingerprints` over `secrets` for a specific credential: a `secrets` regex that spells out the value puts the credential into the config file, where GitLeakGuard (and every other scanner) will find it again. Use `secrets` for patterns, such as a vendor's documented test-key prefix.

Paths are relative to the directory scanned, so a config meant for `scan .` at the repository root does not match the same files when a subdirectory is scanned with `--config`.
