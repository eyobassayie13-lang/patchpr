"""Data models for OpenAPI breaking change detection and AST locator."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import ipaddress
import os
from pathlib import Path
import re
import shlex
import sys
from typing import Any, Literal, Optional
from urllib.parse import urlsplit
from pydantic import BaseModel, ConfigDict, Field, field_validator

REPO_SLUG_RE = re.compile(r"\A[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")


def validate_repo_slug(repo_slug: str) -> str:
    """Validates a GitHub owner/repo slug against path traversal and option injection."""
    if not isinstance(repo_slug, str) or not repo_slug or any(ch.isspace() for ch in repo_slug):
        raise ValueError("repo_slug must be a non-empty 'owner/repo' string without whitespace")
    if not REPO_SLUG_RE.fullmatch(repo_slug):
        raise ValueError("repo_slug must match ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
    if ".." in repo_slug:
        raise ValueError("repo_slug must not contain '..'")
    owner, repo = repo_slug.split("/", 1)
    if owner in (".", "..") or repo in (".", ".."):
        raise ValueError("repo_slug contains invalid path segment")
    if owner.startswith("-") or repo.startswith("-"):
        raise ValueError("repo_slug owner and repo must not start with '-'")
    return repo_slug


def is_disallowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Returns True for private, loopback, link-local, multicast, reserved, unspecified, or CGNAT IPs."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and is_disallowed_ip(ip.ipv4_mapped):
            return True
        if ip.sixtofour is not None and is_disallowed_ip(ip.sixtofour):
            return True
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK:
        return True
    return False


def validate_https_url_syntax(url: str) -> tuple[str, str, int]:
    """Validates strict HTTPS URL syntax and blocks embedded credentials and literal internal IPs."""
    if not isinstance(url, str) or not url:
        raise ValueError("URL must be a non-empty string")
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise ValueError("URL must not contain whitespace or control characters")

    parsed = urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise ValueError("Only https:// URLs are allowed")
    if (
        not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        raise ValueError("URL must include a host and must not contain embedded credentials")

    raw_host = parsed.hostname
    if not raw_host:
        raise ValueError("URL is missing a valid hostname")
    host = raw_host.strip().lower().rstrip(".")
    if not host or host == "localhost" or host.endswith(".localhost"):
        raise ValueError(f"Disallowed hostname '{host or raw_host}'")

    try:
        port = 443 if parsed.port is None else parsed.port
    except ValueError as exc:
        raise ValueError("URL contains an invalid port") from exc
    if not (1 <= port <= 65535):
        raise ValueError("URL port out of range")

    try:
        ip_literal = ipaddress.ip_address(host)
    except ValueError:
        ip_literal = None
    if ip_literal is not None and is_disallowed_ip(ip_literal):
        raise ValueError(f"Disallowed non-public IP address '{host}'")

    return url, host, port


_SHELL_INJECTION_TOKENS = (";", "|", "&", "`", "$(", "${", ">", "<", "\n", "\r", "\x00")
_DISALLOWED_NODE_EXEC_FLAGS = frozenset(
    {"-e", "--eval", "-p", "--print", "-r", "--require", "--import", "--loader", "--experimental-loader"}
)


def has_shell_metacharacters(cmd: str) -> bool:
    """Returns True if cmd contains shell chaining, expansion, redirection, or control characters."""
    return any(tok in cmd for tok in _SHELL_INJECTION_TOKENS)


def validate_verification_command(cmd: str, *, allow_install: bool = False) -> str:
    """Validates an external or profile verification command against the strict PatchPR runner allowlist."""
    if not isinstance(cmd, str) or not cmd.strip():
        raise ValueError("Verification command must be a non-empty string")
    cleaned = cmd.strip()
    if has_shell_metacharacters(cleaned):
        raise ValueError(f"Disallowed shell metacharacter in verification command: {cleaned!r}")
    try:
        tokens = shlex.split(cleaned)
    except ValueError as exc:
        raise ValueError(f"Malformed verification command syntax: {cleaned!r}") from exc
    if not tokens:
        raise ValueError("Verification command must not be empty")

    head = tokens[0]
    norm_head = "python" if head in (sys.executable, "python3", "python") else head
    rest = tokens[1:]

    if norm_head == "pytest":
        return cleaned
    if norm_head == "python" and len(rest) >= 2 and rest[0] == "-m" and rest[1] in ("pytest", "unittest"):
        return cleaned
    if norm_head == "mypy":
        return cleaned
    if norm_head == "ruff" and len(rest) >= 1 and rest[0] == "check":
        return cleaned
    if norm_head in ("tsc", "./node_modules/.bin/tsc") and len(rest) >= 1 and rest[0] == "--noEmit":
        return cleaned
    if norm_head == "npm" and len(rest) >= 1:
        if rest == ["test"] or rest == ["test", "--silent"] or (len(rest) >= 2 and rest[:2] == ["test", "--"]):
            return cleaned
        if len(rest) == 2 and rest[0] == "run" and rest[1] in ("test", "test:unit", "test:integration"):
            return cleaned
    if (
        norm_head == "node"
        and len(rest) >= 1
        and "--test" in rest
        and all(
            arg not in _DISALLOWED_NODE_EXEC_FLAGS
            and not any(arg.startswith(f"{flag}=") for flag in _DISALLOWED_NODE_EXEC_FLAGS)
            for arg in rest
        )
    ):
        return cleaned
    if norm_head in ("pnpm", "yarn") and rest == ["test"]:
        return cleaned

    if allow_install:
        if norm_head == "npm" and len(rest) >= 1 and rest[0] == "ci":
            if all(flag in ("--ignore-scripts", "--no-audit", "--no-fund", "--silent") for flag in rest[1:]):
                return cleaned
        if (
            (head in ("pip", "pip3") and len(rest) >= 3 and rest[0] == "install")
            or (norm_head == "python" and len(rest) >= 5 and rest[:3] == ["-m", "pip", "install"])
        ):
            pip_args = rest[1:] if head in ("pip", "pip3") else rest[3:]
            if (
                len(pip_args) == 2
                and pip_args[0] == "-r"
                and not pip_args[1].startswith(("-", "/", "~"))
                and ".." not in Path(pip_args[1]).parts
                and "://" not in pip_args[1]
            ):
                return cleaned

    raise ValueError(f"Disallowed verification command: {cleaned!r}")


class ChangeType(str, Enum):
    """Types of breaking changes detected between OpenAPI specifications."""

    ENDPOINT_REMOVED = "ENDPOINT_REMOVED"
    ENDPOINT_METHOD_CHANGED = "ENDPOINT_METHOD_CHANGED"
    REQUIRED_PARAM_ADDED = "REQUIRED_PARAM_ADDED"
    REQUEST_FIELD_REMOVED = "REQUEST_FIELD_REMOVED"
    REQUEST_FIELD_RENAMED = "REQUEST_FIELD_RENAMED"
    REQUEST_FIELD_TYPE_CHANGED = "REQUEST_FIELD_TYPE_CHANGED"
    REQUIRED_REQUEST_FIELD_ADDED = "REQUIRED_REQUEST_FIELD_ADDED"
    RESPONSE_FIELD_REMOVED = "RESPONSE_FIELD_REMOVED"
    RESPONSE_FIELD_RENAMED = "RESPONSE_FIELD_RENAMED"
    RESPONSE_FIELD_TYPE_CHANGED = "RESPONSE_FIELD_TYPE_CHANGED"
    SCHEMA_FIELD_REMOVED = "SCHEMA_FIELD_REMOVED"
    SCHEMA_FIELD_TYPE_CHANGED = "SCHEMA_FIELD_TYPE_CHANGED"
    SCHEMA_REQUIRED_FIELD_ADDED = "SCHEMA_REQUIRED_FIELD_ADDED"
    PARAMETER_REMOVED = "PARAMETER_REMOVED"
    PARAMETER_TYPE_CHANGED = "PARAMETER_TYPE_CHANGED"
    ENUM_VALUE_REMOVED = "ENUM_VALUE_REMOVED"
    RESPONSE_ENUM_VALUE_ADDED = "RESPONSE_ENUM_VALUE_ADDED"
    RESPONSE_STATUS_REMOVED = "RESPONSE_STATUS_REMOVED"
    REQUEST_MEDIA_TYPE_REMOVED = "REQUEST_MEDIA_TYPE_REMOVED"
    RESPONSE_MEDIA_TYPE_REMOVED = "RESPONSE_MEDIA_TYPE_REMOVED"
    REQUEST_BODY_REQUIRED_CHANGED = "REQUEST_BODY_REQUIRED_CHANGED"
    SECURITY_REQUIREMENT_ADDED = "SECURITY_REQUIREMENT_ADDED"
    CONSTRAINT_TIGHTENED = "CONSTRAINT_TIGHTENED"
    UNSUPPORTED_OR_AMBIGUOUS_CHANGE = "UNSUPPORTED_OR_AMBIGUOUS_CHANGE"


class BreakingChange(BaseModel):
    """Represents a single breaking change between two OpenAPI specs."""

    model_config = ConfigDict(frozen=True)

    change_type: ChangeType
    method: str
    path: str
    field_path: Optional[str] = None
    old_value: Optional[str] = None
    new_value: Optional[str] = None
    summary: str
    requires_review: bool = False


class CodeTarget(BaseModel):
    """Represents a code location affected by a breaking change."""

    file_path: str
    language: Literal["python", "typescript", "javascript"]
    symbol_name: Optional[str] = None
    start_line: int
    end_line: int
    imports_header: str
    snippet: str
    matched_changes: list[BreakingChange] = Field(default_factory=list)
    is_caller_reference: bool = False
    is_type_definition: bool = False


class PatchEdit(BaseModel):
    """Represents a search/replace edit block for modifying a source file."""

    model_config = ConfigDict(frozen=True)

    file_path: str
    search_block: str
    replace_block: str
    rationale: str = ""


class PatchBatch(BaseModel):
    """Container for structured LLM patch output."""

    edits: list[PatchEdit] = Field(default_factory=list)


class MigrationOutcome(str, Enum):
    """Explicit outcome of a migration pipeline or sandbox verification run."""

    NO_CHANGES = "no_changes"
    NO_IMPACT = "no_impact"
    NEEDS_REVIEW = "needs_review"
    PATCH_GENERATED = "patch_generated"
    VERIFICATION_FAILED = "verification_failed"
    VERIFIED = "verified"
    APPLY_FAILED = "apply_failed"


class CheckResult(BaseModel):
    """Structured outcome of a single verification command execution."""

    name: str
    status: Literal["passed", "failed", "timed_out", "skipped"]
    command: Optional[str] = None
    duration_seconds: Optional[float] = None
    output_summary: Optional[str] = None


class DependencyPrepResult(BaseModel):
    """Outcome of repository dependency layout inspection and controlled preparation."""

    supported: bool
    complete: bool
    detected_format: Optional[str] = None
    summary: str
    check_name: str = "dependency_preparation"


class MigrationResult(BaseModel):
    """Result of breaking change detection, AST targeting, patching, and verification."""

    changes: list[BreakingChange] = Field(default_factory=list)
    targets_found: int = 0
    edits_applied: list[PatchEdit] = Field(default_factory=list)
    verification_passed: bool = False
    verification_output: str = ""
    unified_diff: str = ""
    outcome: MigrationOutcome = MigrationOutcome.VERIFICATION_FAILED
    checks: list[CheckResult] = Field(default_factory=list)
    unapplied_errors: list[str] = Field(default_factory=list)
    old_spec_sha256: Optional[str] = None
    new_spec_sha256: Optional[str] = None
    # The same verification command(s) run against the UNPATCHED repository, in a separate
    # sandbox, before any edit (empty when no baseline ran). Evidence only: it never upgrades an
    # outcome. baseline_verdict is one of the BASELINE_* constants below.
    baseline_checks: list[CheckResult] = Field(default_factory=list)
    baseline_verdict: str | None = None
    baseline_summary: str | None = None
    # Modified file -> indices into `changes` that the locator tied to code in that file.
    file_change_links: dict[str, list[int]] = Field(default_factory=dict)


# Pre-patch baseline vs post-patch verification (MigrationResult.baseline_verdict).
BASELINE_FAILED_BEFORE_PASSED_AFTER = "failed_before_passed_after"
BASELINE_PASSED_BEFORE_AND_AFTER = "passed_before_and_after"
BASELINE_STILL_FAILING = "still_failing"
BASELINE_REGRESSED = "regressed"
BASELINE_COVERAGE_CAVEAT = (
    "Baseline tests passed both before and after; no new failures were introduced, though "
    "existing tests may not exercise the breaking change."
)


class GitHubRunStatus(str, Enum):
    """Execution status for GitHub PR automation runs."""

    NO_CHANGES = "NO_CHANGES"
    NO_IMPACT = "NO_IMPACT"
    FAILED = "FAILED"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    VERIFIED_DRY_RUN = "VERIFIED_DRY_RUN"
    VERIFIED_PUSH_FAILED = "VERIFIED_PUSH_FAILED"
    PUSHED_PR_FAILED = "PUSHED_PR_FAILED"
    PR_CREATED = "PR_CREATED"


class GitHubMigrationResult(BaseModel):
    """Result of full GitHub automation run: clone -> migrate -> verify -> push -> PR."""

    repo_slug: str
    base_branch: str
    base_commit_sha: Optional[str] = None
    migration_branch: Optional[str] = None
    status: GitHubRunStatus
    pr_url: Optional[str] = None
    pr_number: Optional[int] = None
    # True when pr_url is a GitHub *draft* PR opened for unverified (NEEDS_REVIEW) work.
    is_draft: bool = False
    # Why a draft PR could not be opened for NEEDS_REVIEW work (the job stays needs_review).
    draft_pr_error: str | None = None
    error_stage: Optional[str] = None
    error_message: Optional[str] = None
    migration_result: Optional[MigrationResult] = None
    old_spec_sha256: Optional[str] = None
    new_spec_sha256: Optional[str] = None
    spec_retrieved_at: Optional[datetime] = None


class LeaseLostError(RuntimeError):
    """Raised when a worker loses its DB lease before an irreversible GitHub operation."""


class SpecProvenanceMismatchError(RuntimeError):
    """Raised when recorded OpenAPI spec SHA-256 provenance conflicts with new or mutated content."""


class WorkspaceQuotaExceededError(RuntimeError):
    """Raised when repository or sandbox workspace size or file count exceeds configured quotas."""


class StaleBaseCommitError(RuntimeError):
    """Raised when the remote base branch advanced beyond base_commit_sha before publication."""


class SandboxUnavailableError(RuntimeError):
    """Raised when a required isolated sandbox backend (e.g. Docker daemon) is unavailable."""


class ProviderAuthError(RuntimeError):
    """Raised when an AI provider rejects credentials (HTTP 401/403) or tenant keys are missing.

    key_invalid=False marks a refusal that says nothing about the key itself (OpenRouter 402:
    the account is out of credits), so the worker leaves the stored key active.
    """

    def __init__(self, provider: str, message: str, *, key_invalid: bool = True) -> None:
        self.provider = provider
        self.message = message
        self.key_invalid = key_invalid
        super().__init__(message)


ALLOWED_TENANT_MODELS: dict[str, tuple[str, ...]] = {
    "groq": (
        "openai/gpt-oss-120b",
        "openai/gpt-oss-20b",
        "qwen/qwen3.8-27b",
    ),
    "gemini": (
        "gemini-3.8-flash",
        "gemini-3.6-flash",
        "gemini-3.5-flash-lite",
    ),
    "openai": (
        "gpt-6.2-sol",
        "gpt-6.1-terra",
        "gpt-6-luna",
        "gpt-6.3-astra",
    ),
    "anthropic": (
        "claude-sonnet-5-5",
        "claude-opus-5-5",
        "claude-haiku-5-5",
    ),
    "openrouter": (
        "anthropic/claude-sonnet-5.5",
        "openai/gpt-6.2-sol",
        "openrouter/free",
    ),
}

# Every provider a tenant can store a BYOK key for. The order is also the selection priority when
# a tenant has several active keys (see JobRepository.load_tenant_credentials): earlier wins.
TENANT_PROVIDERS: tuple[str, ...] = ("groq", "gemini", "openai", "anthropic", "openrouter")

# Model used when a key was saved without one. Groq and Gemini keep their own fallback chains in
# patchpr.patcher; the hosted providers below run exactly one model per job.
DEFAULT_PROVIDER_MODELS: dict[str, str] = {
    "openai": "gpt-6.2-sol",
    "anthropic": "claude-sonnet-5-5",
    "openrouter": "anthropic/claude-sonnet-5.5",
}


@dataclass(frozen=True)
class ProviderCredentials:
    """Immutable, non-leaking per-job AI provider credentials."""

    groq_key: Optional[str] = field(default=None, repr=False)
    gemini_key: Optional[str] = field(default=None, repr=False)
    openai_key: str | None = field(default=None, repr=False)
    anthropic_key: str | None = field(default=None, repr=False)
    openrouter_key: str | None = field(default=None, repr=False)
    provider: str = "groq"
    model: Optional[str] = None
    allow_fallback: bool = False
    groq_endpoint: Optional[str] = field(default=None, repr=False)
    thinking: Optional[str] = field(default=None, repr=False)
    allow_env_overrides: bool = field(default=False, repr=False)
    # Shared, mutable per-job budget (patchpr.budget.TokenBudget); None means unlimited.
    token_budget: Any = field(default=None, repr=False, compare=False)

    def __repr__(self) -> str:
        def state(key: str | None) -> str:
            return "set" if key else "unset"

        return (
            f"ProviderCredentials(provider={self.provider!r}, model={self.model!r}, "
            f"groq='{state(self.groq_key)}', gemini='{state(self.gemini_key)}', "
            f"openai='{state(self.openai_key)}', anthropic='{state(self.anthropic_key)}', "
            f"openrouter='{state(self.openrouter_key)}', allow_fallback={self.allow_fallback!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()

    def secrets(self) -> list[str]:
        """Returns non-empty API keys for secret redaction registration."""
        return [
            key
            for key in (self.groq_key, self.gemini_key, self.openai_key, self.anthropic_key, self.openrouter_key)
            if key
        ]

    def key_for(self, provider: str) -> str | None:
        """The stored key for provider (one of TENANT_PROVIDERS), or None."""
        return {
            "groq": self.groq_key,
            "gemini": self.gemini_key,
            "openai": self.openai_key,
            "anthropic": self.anthropic_key,
            "openrouter": self.openrouter_key,
        }.get((provider or "").strip().lower())

    @classmethod
    def from_env(cls) -> "ProviderCredentials":
        """Loads credentials and overrides from os.environ for standalone CLI execution."""
        groq_key = os.environ.get("GROQ_API_KEY") or os.environ.get("OPENAI_API_KEY") or None
        gemini_key = os.environ.get("GEMINI_API_KEY") or None
        raw_provider = os.environ.get("PATCHPR_PROVIDER")
        if raw_provider and raw_provider.strip():
            provider = raw_provider.lower().strip()
        else:
            provider = "groq" if bool(os.environ.get("GROQ_API_KEY")) else "gemini"
        model = os.environ.get("PATCHPR_MODEL") or None
        endpoint = os.environ.get("PATCHPR_BASE_URL") or os.environ.get("OPENAI_BASE_URL") or None
        if endpoint and not endpoint.endswith("/chat/completions"):
            endpoint = endpoint.rstrip("/") + "/chat/completions"
        thinking = os.environ.get("PATCHPR_THINKING")
        return cls(
            groq_key=groq_key,
            gemini_key=gemini_key,
            # CLI only (allow_env_overrides): tenant jobs never read provider keys from the environment.
            openai_key=os.environ.get("OPENAI_API_KEY") or None,
            anthropic_key=os.environ.get("ANTHROPIC_API_KEY") or None,
            openrouter_key=os.environ.get("OPENROUTER_API_KEY") or None,
            provider=provider,
            model=model,
            allow_fallback=True,
            groq_endpoint=endpoint,
            thinking=thinking,
            allow_env_overrides=True,
        )


class JobStatus(str, Enum):
    """Persistent migration job lifecycle states (ADR-004)."""

    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    VERIFIED = "verified"
    PR_CREATED = "pr_created"
    NEEDS_REVIEW = "needs_review"
    FAILED = "failed"
    # Terminal, success-like: the specs did not differ, so no migration was needed.
    NO_CHANGES = "no_changes"
    # Terminal, attention-worthy: the API changed but no affected code was located.
    NO_IMPACT = "no_impact"
    # Terminal, by request: withdrawn while still pending or queued, before any worker claimed it.
    CANCELLED = "cancelled"


class MigrationJob(BaseModel):
    """Persistent migration job record tracked across webhook, queue, and worker."""

    id: str
    delivery_id: Optional[str] = None
    tenant_id: Optional[str] = None
    installation_id: Optional[str] = None
    repo_slug: str
    base_branch: Optional[str] = None
    test_cmd: Optional[str] = None
    old_spec_source: str
    new_spec_source: str
    commit_sha: Optional[str] = None
    old_commit_sha: Optional[str] = None
    old_spec_sha256: Optional[str] = None
    new_spec_sha256: Optional[str] = None
    spec_retrieved_at: Optional[datetime] = None
    migration_branch: Optional[str] = None
    status: JobStatus = JobStatus.PENDING
    error_stage: Optional[str] = None
    error_message: Optional[str] = None
    claimed_by: Optional[str] = None
    claim_token: Optional[str] = None
    lease_expires_at: Optional[datetime] = None
    attempts: int = 0  # claims so far, crash recoveries included (F-4)
    tokens_used: int = 0  # AI tokens charged to this job across all attempts (F-4)
    created_at: datetime
    updated_at: datetime

    @field_validator("repo_slug")
    @classmethod
    def _validate_repo_slug(cls, value: str) -> str:
        return validate_repo_slug(value)

    @field_validator("test_cmd")
    @classmethod
    def _validate_job_test_cmd(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return validate_verification_command(value)


class SpecSnapshot(BaseModel):
    """Content-addressed OpenAPI specification snapshot stored for provenance."""

    sha256: str
    source_url: Optional[str] = None
    content_text: Optional[str] = None
    size_bytes: int
    retrieved_at: datetime


class JobEvent(BaseModel):
    """Append-only audit event recording a migration job state transition."""

    id: str
    job_id: str
    event_type: str
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class PullRequestRecord(BaseModel):
    """Pull request metadata linked to a verified migration job."""

    id: str
    job_id: str
    branch_name: str
    github_pr_url: str
    pr_number: Optional[int] = None
    status: str = "open"
    created_at: datetime


