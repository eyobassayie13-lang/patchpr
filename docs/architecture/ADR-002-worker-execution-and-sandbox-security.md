# ADR-002: Worker Execution and Sandbox Security

- **Status:** Accepted
- **Date:** 2026-11-25
- **Decision owners:** PatchPR maintainers
- **Related milestones:** 2B, 2C
- **Related ADRs:** ADR-001, ADR-003, ADR-004, ADR-005

## Context

PatchPR will process repositories that it does not own. Running repository tests, build scripts, package scripts, or other verification commands can execute arbitrary code. AI-generated edits are also untrusted input until they have passed deterministic checks and verification.

The current verifier (`patchpr/verifier.py`) copies the target repository into a `TemporaryDirectory` and runs verification commands there. That is useful for preventing ordinary edits from being written directly to the original checkout, but it is not a complete security sandbox. As of v0.2.0:

- `shutil.copytree(..., symlinks=True)` preserves symlinks.
- Existing `node_modules` directories may be symlinked from the original repository into the temporary workspace.
- `_run_test()` invokes `subprocess.run()` with `shell=True`.
- `_run_test()` starts from `os.environ.copy()`, so the child process inherits the parent environment unless explicitly removed.
- `apply_edits_safely()` resolves `(work_path / edit.file_path)` but does not currently verify that the resolved destination remains under `work_path`.

The architecture blueprint explicitly warns that a temporary directory is not a complete sandbox and calls for OS-level isolation, restricted network access, CPU/memory limits, execution timeouts, and filesystem controls.

## Decision

Treat **workspace isolation** and **security isolation** as two different guarantees.

1. Every migration operates on a disposable checkout/workspace, never directly on the customer's working tree or default branch.
2. The existing temporary-directory verifier is considered a workspace-copy mechanism, not a security boundary against malicious repository code.
3. Do not run arbitrary code from untrusted repositories in the current verifier configuration. During 2B, use a controlled test repository and trusted verification commands until an OS/container-level sandbox is available.
4. Before production execution of untrusted repositories, run verification in a separately controllable worker execution environment with restricted privileges and resources.
5. A migration is eligible for Git push only after every required edit has been applied and every configured verification command has passed. A failure or incomplete result must stop before push/PR creation.

### Milestone boundary

- **2B:** use a disposable clone/workspace and the existing engine verification flow for controlled test repositories. Keep the execution interface separable from GitHub API operations. Do not add a persistent distributed queue merely to complete the PR flow.
- **2C:** introduce the independently runnable background worker and database-backed job dispatch described by the architecture blueprint. The worker must call the same engine boundary defined by ADR-001.
- **Before untrusted production execution:** complete the security controls below. A temporary directory alone is not sufficient for this gate.

### Required controls before untrusted repository execution

- Run as a non-root, unprivileged identity with no ambient capabilities.
- Use container/OS isolation with CPU, memory, process-count, disk, and wall-clock limits.
- Restrict outbound network access by default; allow only explicitly required destinations when justified.
- Mount the workspace as the only writable project area; keep runtime/system files read-only where practical.
- Do not mount the host Docker socket, SSH agent, cloud metadata credentials, developer home directory, or host Git credentials.
- Pass a minimal, explicit environment allowlist to the verifier. Do not inherit GitHub App private keys, installation tokens, provider API keys, or unrelated host secrets.
- Do not install dependencies from a repository as an implicit part of verification. Dependency installation requires a separately designed, constrained policy.
- Enforce command timeouts and resource limits independently of any timeout requested by the repository.
- Capture and redact logs; never print credentials or authenticated remote URLs.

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

## Acceptance criteria

- The 2B PR flow runs only against a disposable clone and a controlled test repository until the stronger sandbox is ready.
- Path traversal and symlink-escape edits are rejected before a file is modified.
- Verification subprocesses receive a minimal environment and never receive GitHub credentials or provider API keys.
- A failed verifier, unapplied edit, timeout, or sandbox error prevents push and PR creation.
- The worker can later invoke the same engine interface without importing GitHub-specific logic into the engine.
