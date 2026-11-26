"""HMAC-SHA256 webhook signature verification helpers (ADR-004)."""

import hashlib
import hmac
from typing import Optional


def verify_github_signature(
    raw_body: bytes,
    signature_header: Optional[str],
    secret: str,
) -> bool:
    """Verifies GitHub X-Hub-Signature-256 against raw request bytes in constant time.

    Fails closed when the secret is unset/blank or the header lacks a `sha256=` prefix.
    """
    if not secret or not secret.strip():
        return False
    if not signature_header or not signature_header.startswith("sha256="):
        return False

    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    expected = f"sha256={digest}"
    return hmac.compare_digest(expected, signature_header)
