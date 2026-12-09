"""Content-based secret redaction for text sent to an external AI provider.

Filenames say little about what a file holds (``config.py``, ``appsettings.json``), so every piece
of repository-derived text is scanned for credentials by content before it enters an LLM prompt.
Detection is intentionally biased towards over-redaction: a redacted value can cost the model some
context, while a missed one leaks a credential to a third party.

Callers only ever receive the redacted text and the *kinds* of secrets found, never their values,
so reporting a redaction cannot itself leak the secret.
"""

import os
import re
from collections import Counter
from collections.abc import Callable, Iterable
from itertools import pairwise
from pathlib import Path

from patchpr.sandbox.executor import _redact_secrets as _redact_runtime_secrets

REDACTED = "[REDACTED]"

# A detected value is also scrubbed everywhere else it appears (e.g. a password echoed by a failing
# assertion) only if it looks like a credential rather than a word, so a weak value such as
# TOKEN_TYPE = "Bearer" cannot clobber ordinary code.
_PROPAGATE_MIN_LEN = 8
_PROPAGATE_ANY_LEN = 16

# Bounds for the local repository scan that learns which literal values are secrets.
_SCAN_MAX_FILES = 5000
_SCAN_MAX_FILE_BYTES = 256 * 1024
_SCAN_SKIP_DIRS = frozenset({
    ".git", "node_modules", "venv", ".venv", "__pycache__", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", ".tox", "dist", "build", ".next", "coverage",
})

# Well-known credential formats, redacted wherever they appear.
_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
    )),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}")),
    ("stripe_webhook_secret", re.compile(r"\bwhsec_[A-Za-z0-9]{16,}")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[opsur]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
)

# scheme://user:password@host  -> password group redacted (DATABASE_URL, REDIS_URL, AMQP, ...).
_URL_CREDENTIAL_RE = re.compile(
    r"(?P<pre>\b[A-Za-z][A-Za-z0-9+.-]*://[^\s:/@\"'`]*:)(?P<val>[^\s@/\"'`]+)(?P<post>@)"
)

# ADO.NET / JDBC / ODBC style key=value connection strings: "...;Password=xyz;".
_CONN_STRING_PASSWORD_RE = re.compile(
    r"(?P<pre>(?<![A-Za-z0-9_])(?:password|pwd|passwd)\s*(?<![!<>=])=(?![=>])\s*)(?P<val>'[^'\n]*'|\"[^\"\n]*\"|[^;\"'`\s(),]++)(?!\s*[,)])",
    re.IGNORECASE,
)

# Identifier segments that mark a variable/key as holding a secret. Matching whole segments of a
# split identifier (DB_PASS -> db, pass; dbPass -> db, pass) catches short names like PASS without
# also matching 'passenger', 'bypass' or 'tokenizer'.
_SECRET_SEGMENTS = frozenset({
    "pass", "passwd", "password", "passphrase", "pwd", "secret", "secrets", "token",
    "apikey", "credential", "credentials", "privatekey", "accesskey", "secretkey",
    "authkey", "signingkey", "encryptionkey", "connectionstring", "connstr", "dsn",
})
_SECRET_SEGMENT_PAIRS = frozenset({
    ("api", "key"), ("private", "key"), ("access", "key"), ("secret", "key"), ("auth", "key"),
    ("signing", "key"), ("encryption", "key"), ("client", "secret"), ("connection", "string"),
    ("database", "url"), ("db", "url"),
})
_NON_SECRET_LITERALS = frozenset({"", "none", "null", "nil", "undefined", "true", "false"})

_IDENT = r"[A-Za-z_$][A-Za-z0-9_$.-]*"
_TYPE_ANNOTATION = r"(?:\s*:\s*[A-Za-z_][A-Za-z0-9_.\[\]|<>, ]*?)?"

# name = "value" / name: "value" / "name": "value" / name: str = "value" / name := "value" / name => "value"
_QUOTED_ASSIGN_RE = re.compile(
    rf"""(?P<pre>(?P<kq>["'`]?)(?P<name>{_IDENT})(?P=kq){_TYPE_ANNOTATION}\s*(?::=|=>|=(?!=)|:)\s*)"""
    r"""(?P<q>["'`])(?P<val>[^"'`\n]*)(?P=q)"""
)
# getenv("DB_PASS", "fallback") / environ.get('API_KEY', 'fallback') / process.env.X ?? "fallback"
_ENV_DEFAULT_RE = re.compile(
    rf"""(?P<pre>(?P<kq>["'])(?P<name>{_IDENT})(?P=kq)\s*,\s*)(?P<q>["'])(?P<val>[^"'\n]*)(?P=q)"""
)
_ENV_COALESCE_RE = re.compile(
    rf"""(?P<pre>\benv\.(?P<name>{_IDENT})\s*(?:\?\?|\|\|)\s*)(?P<q>["'`])(?P<val>[^"'`\n]*)(?P=q)"""
)
# Unquoted NAME=value (.env, shell, ini). Only a complete bare token counts as a value, so code like
# `password = get_pw()` or `token = os.environ["TOKEN"]` is left alone.
_BARE_ASSIGN_RE = re.compile(
    rf"""(?P<pre>(?<![A-Za-z0-9_$.])(?P<name>{_IDENT})\s*(?<![!<>=])=(?![=>])\s*)"""
    r"""(?P<val>[^\s"'`()\[\]{},;=]+)(?=\s*(?:$|#|;|,|//))""",
    re.MULTILINE,
)
# Unquoted YAML-style `password: hunter2`. Values without a digit or symbol look like type
# annotations (`token: str`, `api_key: SecretStr`) and are left alone.
_BARE_COLON_RE = re.compile(
    rf"""(?P<pre>(?<![A-Za-z0-9_$.])(?P<name>{_IDENT})\s*:\s+)"""
    r"""(?P<val>(?=[^\s"'`()\[\]{},;]*[0-9!@#%^&*+/~\-])[^\s"'`()\[\]{},;]+)(?=\s*(?:$|#))""",
    re.MULTILINE,
)
_CODE_REFERENCE_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*$")
_ENV_STYLE_ASSIGN_RE = re.compile(r"^[A-Z][A-Z0-9_]*=$")
_SEGMENT_SPLIT_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|[0-9]|\b|_)|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")


def _name_segments(name: str) -> list[str]:
    segments: list[str] = []
    # Only the last attribute matters: config.dbPass -> dbPass, process.env.DB_PASS -> DB_PASS.
    for part in re.split(r"[_$\-]+", name.rsplit(".", 1)[-1]):
        segments.extend(s.lower() for s in _SEGMENT_SPLIT_RE.findall(part))
    return segments


def is_secret_name(name: str) -> bool:
    """True if an identifier or config key looks like it holds a credential (DB_PASS, dbPass, API_KEY)."""
    segments = _name_segments(name)
    if any(s in _SECRET_SEGMENTS for s in segments):
        return True
    if any(pair in _SECRET_SEGMENT_PAIRS for pair in pairwise(segments)):
        return True
    joined = "".join(segments)
    return any(word in joined for word in ("password", "passwd", "apikey", "privatekey", "secretkey"))


def _is_propagatable(value: str) -> bool:
    if len(value) < _PROPAGATE_MIN_LEN or any(c.isspace() for c in value):
        return False
    return len(value) >= _PROPAGATE_ANY_LEN or any(not c.isalpha() for c in value)


def _is_redactable_value(value: str) -> bool:
    stripped = value.strip()
    return stripped.lower() not in _NON_SECRET_LITERALS and REDACTED not in stripped


def _redact(text: str, known_values: Iterable[str]) -> tuple[str, Counter[str], set[str]]:
    found: Counter[str] = Counter()
    values: set[str] = set()

    def _record(kind: str, value: str, *, distinctive: bool = False) -> None:
        found[kind] += 1
        if distinctive or _is_propagatable(value):
            values.add(value)

    redacted = _redact_runtime_secrets(text)
    if redacted != text:
        found["runtime_secret"] += 1

    for kind, pattern in _TOKEN_PATTERNS:
        def _sub_token(m: re.Match[str], kind: str = kind) -> str:
            _record(kind, m.group(0), distinctive=True)
            return REDACTED
        redacted = pattern.sub(_sub_token, redacted)

    def _value_sub(kind: str, *, needs_secret_name: bool, bare: bool = False) -> Callable[[re.Match[str]], str]:
        def _sub(m: re.Match[str]) -> str:
            value = m.group("val")
            if needs_secret_name and not is_secret_name(m.group("name")):
                return m.group(0)
            # An unquoted identifier is a code reference (self.api_key = api_key), not a literal,
            # except in env-file style NAME=value lines.
            if bare and _CODE_REFERENCE_RE.match(value) and not _ENV_STYLE_ASSIGN_RE.match(m.group("pre")):
                return m.group(0)
            inner = value[1:-1] if value[:1] in "'\"" and value[-1:] == value[:1] and len(value) > 1 else value
            if not _is_redactable_value(inner):
                return m.group(0)
            _record(kind, inner)
            groups = m.groupdict()
            q = groups.get("q") or ""
            post = groups.get("post") or ""
            return f"{m.group('pre')}{q}{REDACTED}{q}{post}"
        return _sub

    redacted = _URL_CREDENTIAL_RE.sub(_value_sub("url_password", needs_secret_name=False), redacted)
    redacted = _CONN_STRING_PASSWORD_RE.sub(_value_sub("connection_string_password", needs_secret_name=False), redacted)
    for pattern in (_QUOTED_ASSIGN_RE, _ENV_DEFAULT_RE, _ENV_COALESCE_RE):
        redacted = pattern.sub(_value_sub("secret_assignment", needs_secret_name=True), redacted)
    redacted = _BARE_ASSIGN_RE.sub(_value_sub("secret_assignment", needs_secret_name=True, bare=True), redacted)
    redacted = _BARE_COLON_RE.sub(_value_sub("secret_assignment", needs_secret_name=True), redacted)

    # A detected value may also appear elsewhere without its name, e.g. in a failing assertion
    # printed by the test runner; scrub every copy, longest first.
    echoes = 0
    for value in sorted(values | {v for v in known_values if v}, key=len, reverse=True):
        if value in redacted:
            echoes += redacted.count(value)
            redacted = redacted.replace(value, REDACTED)
    if echoes:
        found["known_secret_value"] += echoes

    return redacted, found, values


def redact_text(text: str, known_values: Iterable[str] = ()) -> tuple[str, Counter[str]]:
    """Redacts credentials from text; returns the redacted text and a count of each kind found.

    known_values are literal secrets learned elsewhere (see collect_repository_secret_values) and
    are scrubbed wherever they appear, even with no tell-tale name or prefix next to them.
    The returned counter names only categories (``aws_access_key``, ``secret_assignment``, ...),
    never values, so it is safe to log.
    """
    if not text:
        return "", Counter()
    redacted, found, _ = _redact(text, known_values)
    return redacted, found


def redact_for_llm(text: str, known_values: Iterable[str] = ()) -> str:
    """Convenience wrapper returning only the redacted text."""
    return redact_text(text, known_values)[0]


def collect_secret_values(text: str) -> set[str]:
    """Literal credential values detected in text that are distinctive enough to scrub anywhere."""
    if not text:
        return set()
    return _redact(text, ())[2]


def collect_repository_secret_values(root: Path) -> frozenset[str]:
    """Scans a local checkout (bounded) for literal credential values.

    The scan is purely local: file contents are only inspected here so that copies of a secret
    echoed elsewhere (test output, assertion diffs) can be scrubbed before a prompt is built.
    Every file is considered, including .env and config files, because those hold the values that
    must never be sent. Symlinks and vendored/build directories are skipped.
    """
    values: set[str] = set()
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SCAN_SKIP_DIRS]
        for name in filenames:
            path = Path(dirpath) / name
            try:
                if path.is_symlink() or path.stat().st_size > _SCAN_MAX_FILE_BYTES:
                    continue
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            values |= collect_secret_values(text)
            scanned += 1
            if scanned >= _SCAN_MAX_FILES:
                return frozenset(values)
    return frozenset(values)


def describe_redactions(found: Counter[str]) -> str:
    """Human-readable summary of what was redacted (kinds and counts only, never values)."""
    return ", ".join(f"{kind} x{count}" for kind, count in sorted(found.items()))
