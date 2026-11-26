"""Data models for OpenAPI breaking change detection and AST locator."""

from datetime import datetime
from enum import Enum
from typing import Any, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field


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


class CodeTarget(BaseModel):
    """Represents a code location affected by a breaking change."""

    file_path: str
    language: Literal["python", "typescript"]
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


class MigrationResult(BaseModel):
    """Result of breaking change detection, AST targeting, patching, and verification."""

    changes: list[BreakingChange] = Field(default_factory=list)
    targets_found: int = 0
    edits_applied: list[PatchEdit] = Field(default_factory=list)
    verification_passed: bool = False
    verification_output: str = ""
    unified_diff: str = ""


class GitHubRunStatus(str, Enum):
    """Execution status for GitHub PR automation runs."""

    NO_CHANGES = "NO_CHANGES"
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
    error_stage: Optional[str] = None
    error_message: Optional[str] = None
    migration_result: Optional[MigrationResult] = None


class JobStatus(str, Enum):
    """Persistent migration job lifecycle states (ADR-004)."""

    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    VERIFIED = "verified"
    PR_CREATED = "pr_created"
    NEEDS_REVIEW = "needs_review"
    FAILED = "failed"


class MigrationJob(BaseModel):
    """Persistent migration job record tracked across webhook, queue, and worker."""

    id: str
    delivery_id: Optional[str] = None
    repo_slug: str
    base_branch: Optional[str] = None
    old_spec_source: str
    new_spec_source: str
    commit_sha: Optional[str] = None
    status: JobStatus = JobStatus.PENDING
    error_stage: Optional[str] = None
    error_message: Optional[str] = None
    claimed_by: Optional[str] = None
    lease_expires_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime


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


