# ADR-002: Worker Execution and Sandbox Security

- **Status:** Implemented (verified in v0.7.1 and v0.8.0; amended by unreleased post-v0.8.0 remediation, see CHANGELOG `[Unreleased]`)
- **Date:** 2026-11-25 (Modernized 2026-11-30)
- **Decision owners:** PatchPR maintainers
- **Related milestones:** 2B, 2C, Pre-SaaS Hardening (`v0.7.1`)
- **Related ADRs:** ADR-001, ADR-003, ADR-004, ADR-005

## Context

PatchPR processes untrusted repositories where test commands, verification profiles, or dependency manifests can execute arbitrary code, and AI-generated edits must be treated as untrusted proposals until deterministic validation and isolated verification pass.

To enforce strict defense in depth beyond simple temporary copies, PatchPR separates workspace staging/quotas (`patchpr/sandbox/workspace.py`) from container/subprocess execution (`patchpr/sandbox/executor.py`) and pins an unprivileged runtime container image (`docker/Dockerfile.sandbox`).

## Decision

Treat **workspace isolation** and **security isolation** as two different guarantees.

1. Every migration operates on a disposable checkout/workspace, never directly on the customer's working tree or default branch.
2. The existing temporary-directory verifier is considered a workspace-copy mechanism, not a security boundary against malicious repository code.
3. Do not run arbitrary code from untrusted repositories in the current verifier configuration. During 2B, use a controlled test repository and trusted verification commands until an OS/container-level sandbox is available.
4. Before production execution of untrusted repositories, run verification in a separately controllable worker execution environment with restricted privileges and resources.
5. A migration is eligible for Git push only after every required edit has been applied and every configured verification command has passed. A failure or incomplete result must stop before push/PR creation.

### Enforced Sandbox Controls (Implemented)

- Unprivileged execution (`UID 10001:10001`), `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--read-only` root filesystem, and bounded `--tmpfs` workspace/tmp mounts.
- Strict offline verification (`--network=none`) with CPU (`--cpus`), RAM (`--memory`), swap, and process-count (`--pids-limit`) caps, plus wall-clock timeouts and container teardown (`docker rm -f`).
- Pre-execution lockfile & network policy checks (`validate_dependency_manifests()`), rejecting non-public/custom registries/indexes (`package-lock.json`, `.npmrc`, `pip.conf`, `pyproject.toml`, unpinned `requirements.txt`) as `NEEDS_REVIEW` (`dependency_prep_incomplete`) and running dependency fetches only inside an isolated unprivileged dependency container with zero secrets.
- Workspace size and file-count quota enforcement (`enforce_workspace_quotas()`, `WorkspaceQuotaExceededError`) at clone, sandbox staging, and verification stages.
- Strict path containment and escaping symlink stripping (`strip_escaping_symlinks`), allowlisted verification profiles (`.patchpr.yaml` / `test_cmd`), bounded streaming output capture/redaction, and fail-closed `SandboxUnavailableError` propagation with zero fallback to `--sandbox local` when Docker mode is required.

### Patch path and symlink containment

Before applying an edit, resolve its target and require that the resolved path is beneath the resolved workspace root. Reject absolute paths, `..` traversal, and symlink resolutions that escape the workspace. Apply an equivalent containment check to any file read for retry context. Do not treat a generated `file_path` as trusted merely because it passed Pydantic parsing.

### Credential separation

The GitHub integration uses its short-lived token for clone/push/PR API operations. That token must not be available to repository verification commands. Provider keys are needed only by the patch-generation process and must not be inherited by repository test commands. The orchestration layer should separate these process environments explicitly.

## Alternatives considered

- **Rely only on `TemporaryDirectory`:** rejected because it protects the original checkout from normal writes but does not contain malicious code execution, inherited secrets, network access, or symlink escapes.
- **Run repository scripts directly on the host:** rejected because scripts can modify host files, access credentials, or consume host resources.
- **Add a full orchestration platform or Kubernetes immediately:** rejected as disproportionate for the current MVP. A dedicated container/OS isolation boundary is sufficient as the next security step.
- **Treat passing tests as proof of safety:** rejected. Tests are evidence of functional behavior, not a security guarantee.

## Consequences

### Positive

- GitHub tokens and provider credentials are kept outside untrusted test processes.
- Failed or unsafe migrations cannot mutate the customer's default branch through the PatchPR workflow.
- A later worker can be deployed separately without changing the migration engine's responsibilities.

### Costs and constraints

- Secure execution adds operational complexity and resource-management work.
- Some repositories may require network access or custom test dependencies; those cases need explicit policy rather than permissive defaults.
- The current verifier is not production-safe for arbitrary untrusted repository code until the identified controls are implemented and tested.

## Implementation & Verification (v0.7.1)

- **Modules:** [patchpr/sandbox/executor.py](../../patchpr/sandbox/executor.py), [patchpr/sandbox/workspace.py](../../patchpr/sandbox/workspace.py), [patchpr/verifier.py](../../patchpr/verifier.py), [docker/Dockerfile.sandbox](../../docker/Dockerfile.sandbox).
- **Test suites:**
  - `tests/test_docker_sandbox.py`: ADR-002 Docker flags, fail-closed missing daemon, timeout container cleanup, output truncation, escaping symlink stripping.
  - `tests/test_security_boundaries.py`: Path traversal rejection, credential scrubbing/allowlisting, SSRF/quota boundaries.
  - `tests/test_verification_profiles_and_deps.py`: Lockfile pinning, `.patchpr.yaml` / `test_cmd` allowlist, monorepo root + child subproject verification.
  - `tests/integration/test_docker_live.py` & `tests/integration/test_system_acceptance.py` (`SYS-04`, `SYS-05`, `SYS-06`, `SYS-07`, `SYS-09`).
