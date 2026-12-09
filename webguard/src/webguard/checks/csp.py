"""Content-Security-Policy parsing and evaluation (CSP Level 3 semantics).

A response can carry several policies (several headers, comma-separated
policies in one header, and <meta http-equiv> tags). The browser enforces all
of them, so something is allowed only if *every* policy allows it. The
`weak_*` helpers below therefore report a weakness only when it holds for
every enforced policy.
"""

from __future__ import annotations

from dataclasses import dataclass, field

_HASH_PREFIXES = ("'sha256-", "'sha384-", "'sha512-")
_BROAD_SCRIPT_SOURCES = frozenset({"*", "http:", "https:", "data:", "blob:"})


@dataclass(frozen=True)
class Policy:
    text: str
    directives: dict[str, tuple[str, ...]] = field(default_factory=dict)
    from_meta: bool = False

    def get(self, name: str) -> tuple[str, ...] | None:
        return self.directives.get(name)

    def script_sources(self) -> tuple[str, ...] | None:
        """Sources that govern <script>: script-src, else default-src, else None."""
        sources = self.get("script-src")
        return sources if sources is not None else self.get("default-src")

    def object_sources(self) -> tuple[str, ...] | None:
        sources = self.get("object-src")
        return sources if sources is not None else self.get("default-src")


def parse_policy(text: str, *, from_meta: bool = False) -> Policy:
    """Parse one serialized policy. The first occurrence of a directive wins."""
    directives: dict[str, tuple[str, ...]] = {}
    for part in text.split(";"):
        tokens = part.split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name in directives:
            continue  # duplicates are ignored by browsers
        if from_meta and name in ("frame-ancestors", "report-uri", "sandbox"):
            continue  # not honoured in <meta> policies
        # Keywords, schemes and hosts are case-insensitive; nonce and hash values are not.
        directives[name] = tuple(t if _is_hash_or_nonce(t) else t.lower() for t in tokens[1:])
    return Policy(text=text.strip(), directives=directives, from_meta=from_meta)


def parse_header(value: str) -> list[Policy]:
    """A header value may hold several comma-separated policies."""
    return [parse_policy(p) for p in value.split(",") if p.strip()]


def _is_hash_or_nonce(source: str) -> bool:
    lowered = source.lower()
    return lowered.startswith("'nonce-") or lowered.startswith(_HASH_PREFIXES)


def has_nonce_or_hash(sources: tuple[str, ...]) -> bool:
    return any(_is_hash_or_nonce(s) for s in sources)


def allows_inline_script(policy: Policy) -> bool:
    """True if inline <script> runs. A nonce or hash makes browsers ignore 'unsafe-inline'."""
    sources = policy.script_sources()
    if sources is None:
        return True
    return "'unsafe-inline'" in sources and not has_nonce_or_hash(sources)


def allows_eval(policy: Policy) -> bool:
    sources = policy.script_sources()
    return sources is None or "'unsafe-eval'" in sources


def broad_script_sources(policy: Policy) -> list[str]:
    """Script sources that allow any host. 'strict-dynamic' makes browsers ignore them."""
    sources = policy.script_sources()
    if sources is None:
        return ["(no script-src or default-src)"]
    if "'strict-dynamic'" in sources and has_nonce_or_hash(sources):
        return []
    return [s for s in sources if s in _BROAD_SCRIPT_SOURCES]


def blocks_objects(policy: Policy) -> bool:
    sources = policy.object_sources()
    return sources == ("'none'",)


def restricts_base(policy: Policy) -> bool:
    sources = policy.get("base-uri")
    return sources is not None and "*" not in sources
