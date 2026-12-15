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
import shlex
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path

from patchpr.sandbox.executor import _redact_secrets as _redact_runtime_secrets
from patchpr.sandbox.workspace import IGNORED_WORKSPACE_NAMES

REDACTED = "[REDACTED]"

# A detected value is also scrubbed everywhere else it appears (e.g. a password echoed by a failing
# assertion) only if it looks like a credential rather than a word, so a weak value such as
# TOKEN_TYPE = "Bearer" cannot clobber ordinary code.
_PROPAGATE_MIN_LEN = 8
_PROPAGATE_ANY_LEN = 16

# Bounds for the local repository scan that learns which literal values are secrets. Reaching
# either bound makes the scan incomplete (see SecretScan), never silently "done".
_SCAN_MAX_FILES = 10_000  # callers pass the sandbox file quota; this is only the default
_SCAN_MAX_FILE_BYTES = 2 * 1024 * 1024
# Only directories the sandbox does not copy (IGNORED_WORKSPACE_NAMES) plus installed third-party
# dependencies are excluded. Build output such as dist/ or build/ is copied, so it is scanned.
_SCAN_EXCLUDED_DIRS = IGNORED_WORKSPACE_NAMES | {".patchpr_pydeps"}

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
    ("patchpr_tenant_key", re.compile(r"\bppr_tnt_[A-Za-z0-9]{16,}")),
    ("patchpr_session_token", re.compile(r"\bppr_ses_[A-Za-z0-9]{16,}")),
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
# Annotations and the whitespace before a separator stay on one line: otherwise `class Settings:`
# followed by `DB_PASS = "..."` parses as name=Settings with annotation "DB_PASS", and the
# rejected non-secret match swallows the real assignment.
_TYPE_ANNOTATION = r"(?:[ \t]*:[ \t]*[A-Za-z_][A-Za-z0-9_.\[\]|<>, \t]*?)?"

# name = "value" / name: "value" / "name": "value" / name: str = "value" / name := "value" / name => "value"
_QUOTED_ASSIGN_RE = re.compile(
    rf"""(?P<pre>(?<![A-Za-z0-9_$.-])(?P<kq>["'`]?)(?P<name>{_IDENT})(?P=kq){_TYPE_ANNOTATION}[ \t]*(?::=|=>|=(?!=)|:)\s*)"""
    r"""(?P<q>["'`])(?P<val>[^"'`\n]*)(?P=q)"""
)
# getenv("DB_PASS", "fallback") / environ.get('API_KEY', 'fallback') / process.env.X ?? "fallback"
_ENV_DEFAULT_RE = re.compile(
    rf"""(?P<pre>(?P<kq>["'])(?P<name>{_IDENT})(?P=kq)\s*,\s*)(?P<q>["'])(?P<val>[^"'\n]*)(?P=q)"""
)
# os.environ["DB_PASS"] = "value" / process.env["API_TOKEN"] = 'value'
_SUBSCRIPT_ASSIGN_RE = re.compile(
    rf"""(?P<pre>\[\s*(?P<kq>["'])(?P<name>{_IDENT})(?P=kq)\s*\]\s*(?<![!<>=])=(?![=>])\s*)"""
    r"""(?P<q>["'`])(?P<val>[^"'`\n]*)(?P=q)"""
)
# Inline environment in shell commands: `DB_PASSWORD=value pytest`, `"test": "API_KEY=x jest"`.
_INLINE_ENV_RE = re.compile(
    r"""(?P<pre>(?<![A-Za-z0-9_$.])(?P<name>[A-Z][A-Z0-9_]*)=)"""
    r"""(?P<q>["']?)(?P<val>[^\s"'`;&|]+)(?P=q)(?=\s+\S)"""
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
# Unquoted YAML/INI-style `password: hunter2` / `password: changeme` at the end of a line.
# In code the same shape is a type annotation (`token: str`, `api_key: SecretStr`,
# `password: string`), so a plain word value is only redacted when it does not look like a type:
# see _is_type_like_word.
_BARE_COLON_RE = re.compile(
    rf"""(?P<pre>(?<![A-Za-z0-9_$.])(?P<name>{_IDENT})[ \t]*:[ \t]+)"""
    r"""(?P<val>[^\s"'`()\[\]{},;]+)(?=\s*(?:$|#))""",
    re.MULTILINE,
)
_TYPE_WORDS = frozenset({
    "str", "string", "bytes", "int", "integer", "float", "number", "bool", "boolean", "any",
    "unknown", "object", "dict", "list", "tuple", "set", "none", "null", "nil", "undefined",
    "never", "void", "optional", "secretstr", "secretbytes", "bigint", "symbol", "char",
})
_PLAIN_WORD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
# Every detector needs one of these substrings on the line where a value is learned; used to
# skip irrelevant lines when scanning whole repositories (correctness does not depend on it for
# prompt redaction, which always runs every detector over the full text).
_SCAN_HINTS = (
    r"pass|pwd|secret|token|key|credential|dsn|conn|url|://|eyj|akia|asia|abia|acca|sk_|rk_|whsec_"
    r"|gh[opsur]_|github_pat_|xox[abposr]-|ppr_tnt_|ppr_ses_"
)
_SCAN_HINT_LOWER_RE = re.compile(_SCAN_HINTS)  # searched on lower-cased text (much faster)
_SCAN_HINT_RE = re.compile(_SCAN_HINTS, re.IGNORECASE)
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


def _is_type_like_word(value: str) -> bool:
    """True for bare words that read as a type annotation rather than a configured value."""
    if not _PLAIN_WORD_RE.match(value) or any(c.isdigit() for c in value):
        return False
    return value[0].isupper() or value.lower() in _TYPE_WORDS or "." in value or len(value) < 4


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

    def _value_sub(
        kind: str, *, needs_secret_name: bool, bare: bool = False, colon: bool = False
    ) -> Callable[[re.Match[str]], str]:
        def _sub(m: re.Match[str]) -> str:
            value = m.group("val")
            if needs_secret_name and not is_secret_name(m.group("name")):
                return m.group(0)
            # An unquoted identifier is a code reference (self.api_key = api_key), not a literal,
            # except in env-file style NAME=value lines.
            if bare and _CODE_REFERENCE_RE.match(value) and not _ENV_STYLE_ASSIGN_RE.match(m.group("pre")):
                return m.group(0)
            if colon and _is_type_like_word(value):
                return m.group(0)
            quoted = len(value) > 1 and value[0] in "'\"" and value[-1] == value[0]
            inner = value[1:-1] if quoted else value
            if not _is_redactable_value(inner):
                return m.group(0)
            _record(kind, inner)
            groups = m.groupdict()
            q = groups.get("q") or (value[0] if quoted else "")
            post = groups.get("post") or ""
            return f"{m.group('pre')}{q}{REDACTED}{q}{post}"
        return _sub

    redacted = _URL_CREDENTIAL_RE.sub(_value_sub("url_password", needs_secret_name=False), redacted)
    redacted = _CONN_STRING_PASSWORD_RE.sub(_value_sub("connection_string_password", needs_secret_name=False), redacted)
    for pattern in (_QUOTED_ASSIGN_RE, _SUBSCRIPT_ASSIGN_RE, _ENV_DEFAULT_RE, _ENV_COALESCE_RE, _INLINE_ENV_RE):
        redacted = pattern.sub(_value_sub("secret_assignment", needs_secret_name=True), redacted)
    redacted = _BARE_ASSIGN_RE.sub(_value_sub("secret_assignment", needs_secret_name=True, bare=True), redacted)
    redacted = _BARE_COLON_RE.sub(_value_sub("secret_assignment", needs_secret_name=True, colon=True), redacted)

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


# Flags whose value is a location or a reference, not the secret itself (`--token-file x`).
_REFERENCE_FLAG_SUFFIXES = ("file", "path", "dir", "env", "var", "name")
_AUTH_SCHEMES = frozenset({"bearer", "basic", "token"})


def _is_literal_secret_value(value: str) -> bool:
    cleaned = value.strip().strip("'\"")
    return (
        len(cleaned) >= 3
        and cleaned != "[REDACTED]"
        and not cleaned.startswith("$")  # an environment variable reference, not a value
        and cleaned.lower() not in _NON_SECRET_LITERALS
    )


def redact_command_secrets(cmd: str) -> str:
    """Redacts credentials from a command line (F-3): everything redact_for_llm detects, plus
    literal values of secret-named flags (`--api-key X`, `--password=X`) and `Bearer X` / `Basic X`.

    Best-effort like all content redaction: an opaque value passed positionally or under an
    innocuous flag name is not recognisable.
    """
    if not cmd:
        return cmd
    text = redact_for_llm(cmd)
    try:
        tokens = shlex.split(text)
    except ValueError:
        tokens = text.split()
    words = [w for token in tokens for w in token.split()]  # "Authorization: Bearer X" is one token
    found: list[str] = []
    for i, word in enumerate(words):
        nxt = words[i + 1] if i + 1 < len(words) else ""
        if word.lower() in _AUTH_SCHEMES and i > 0 and words[i - 1].lower().rstrip(":") == "authorization":
            if _is_literal_secret_value(nxt):
                found.append(nxt)
            continue
        if not word.startswith("-"):
            continue
        name, eq, value = word.lstrip("-").partition("=")
        segments = name.lower().replace("_", "-").split("-")
        if not name or not is_secret_name(name) or segments[-1] in _REFERENCE_FLAG_SUFFIXES:
            continue
        candidate = value if eq else ("" if nxt.startswith("-") else nxt)
        if _is_literal_secret_value(candidate):
            found.append(candidate.strip().strip("'\""))
    for value in sorted(set(found), key=len, reverse=True):
        text = text.replace(value, "[REDACTED]")
    return text


def command_contains_secret(cmd: str | None) -> bool:
    """True if redact_command_secrets would change cmd."""
    return bool(cmd) and redact_command_secrets(cmd) != cmd


def collect_secret_values(text: str) -> set[str]:
    """Literal credential values detected in text that are distinctive enough to scrub anywhere."""
    if not text:
        return set()
    # Gather each line containing a hint, plus the following line (value on the next line in
    # pretty-printed JSON/YAML), without a Python-level loop over every line.
    spans: list[tuple[int, int]] = []
    last_end = -1
    lowered = text.lower()
    # lower() keeps offsets for almost all text; fall back when a character changes length.
    hints = (
        _SCAN_HINT_LOWER_RE.finditer(lowered) if len(lowered) == len(text) else _SCAN_HINT_RE.finditer(text)
    )
    for m in hints:
        if m.start() < last_end:
            continue
        start = text.rfind("\n", 0, m.start()) + 1
        end = text.find("\n", m.end())
        end = len(text) if end == -1 else text.find("\n", end + 1)
        end = len(text) if end == -1 else end
        spans.append((start, end))
        last_end = end
    relevant = "\n".join(text[a:b] for a, b in spans)
    values = _redact(relevant, ())[2] if relevant else set()
    for kind, pattern in _TOKEN_PATTERNS:
        if kind == "private_key":
            values.update(m.group(0) for m in pattern.finditer(text))
    return values


@dataclass(frozen=True)
class SecretScan:
    """Result of scanning a checkout for literal secret values.

    complete is False whenever any file the sandbox can read was not inspected (limits reached,
    unreadable files, symlinks escaping the repository). Callers must not treat the values of an
    incomplete scan as covering the repository.
    """

    values: frozenset[str]
    complete: bool
    files_scanned: int
    incomplete_reasons: tuple[str, ...] = ()


def scan_repository_secrets(
    root: Path,
    *,
    max_files: int = _SCAN_MAX_FILES,
    max_file_bytes: int | None = None,
) -> SecretScan:
    """Scans a local checkout (bounded) for literal credential values.

    The scan is purely local: file contents are only inspected here so that copies of a secret
    echoed elsewhere (test output, assertion diffs) can be scrubbed before a prompt is built.
    Every file the sandbox copies is considered, including .env and config files, because those
    hold the values that must never be sent. Non-UTF-8 files are decoded leniently, not skipped.
    """
    file_limit = max_file_bytes if max_file_bytes is not None else _SCAN_MAX_FILE_BYTES
    root_resolved = Path(root).resolve()
    values: set[str] = set()
    scanned = 0
    oversized = unreadable = escaping_links = 0
    hit_file_limit = False

    def _escapes(link: Path) -> bool:
        try:
            return not link.resolve().is_relative_to(root_resolved)
        except (OSError, RuntimeError):
            return True

    for dirpath, dirnames, filenames in os.walk(root_resolved):
        current = Path(dirpath)
        kept_dirs = []
        for d in dirnames:
            if d in _SCAN_EXCLUDED_DIRS:
                continue
            if (current / d).is_symlink():
                # Contained directory links are scanned at their real location; escaping ones
                # expose content outside the checkout that this scan cannot vouch for.
                escaping_links += _escapes(current / d)
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for name in filenames:
            path = current / name
            if path.is_symlink():
                escaping_links += _escapes(path)
                continue
            if scanned >= max_files:
                hit_file_limit = True
                break
            try:
                if path.stat().st_size > file_limit:
                    oversized += 1
                    continue
                text = path.read_bytes().decode("utf-8", errors="replace")
            except OSError:
                unreadable += 1
                continue
            values |= collect_secret_values(text)
            scanned += 1
        if hit_file_limit:
            break

    reasons: list[str] = []
    if hit_file_limit:
        reasons.append(f"file limit of {max_files} reached")
    if oversized:
        reasons.append(f"{oversized} file(s) larger than {file_limit} bytes not scanned")
    if unreadable:
        reasons.append(f"{unreadable} unreadable file(s)")
    if escaping_links:
        reasons.append(f"{escaping_links} symlink(s) pointing outside the repository")
    return SecretScan(
        values=frozenset(values),
        complete=not reasons,
        files_scanned=scanned,
        incomplete_reasons=tuple(reasons),
    )


def describe_redactions(found: Counter[str]) -> str:
    """Human-readable summary of what was redacted (kinds and counts only, never values)."""
    return ", ".join(f"{kind} x{count}" for kind, count in sorted(found.items()))
