"""`snapshot://<sha256>` spec sources: content-addressed specs stored in spec_snapshots.

The hosted-URL poller (patchpr.jobs.hosted_poller) fetches a spec once, stores it, and queues
jobs whose old/new spec sources are `snapshot://<sha256>`. The worker then replays exactly the
bytes the poller diffed and never re-fetches the URL. This scheme is internal: the public
POST /jobs API accepts https:// sources only.
"""

from __future__ import annotations

import re

SNAPSHOT_SCHEME = "snapshot://"
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def snapshot_source(sha256: str) -> str:
    """Builds a snapshot:// source for a stored spec's SHA-256 hex digest."""
    sha = sha256.strip().lower()
    if not _SHA256_RE.match(sha):
        raise ValueError("snapshot sources need a SHA-256 hex digest")
    return f"{SNAPSHOT_SCHEME}{sha}"


def is_snapshot_source(source: str | None) -> bool:
    return bool(source) and str(source).strip().lower().startswith(SNAPSHOT_SCHEME)


def parse_snapshot_source(source: str) -> str:
    """Returns the SHA-256 of a snapshot:// source; ValueError if it is malformed."""
    stripped = source.strip()
    if not stripped.lower().startswith(SNAPSHOT_SCHEME):
        raise ValueError("Not a snapshot:// spec source")
    sha = stripped[len(SNAPSHOT_SCHEME):].lower()
    if not _SHA256_RE.match(sha):
        raise ValueError("snapshot:// spec source must name a SHA-256 hex digest")
    return sha
