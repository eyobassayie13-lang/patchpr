"""FastAPI Webhook Gateway and Job Inspection API for PatchPR (Milestone 2C-2)."""

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from patchpr.api.app import app, create_app

__all__ = ["app", "create_app"]


def __getattr__(name: str) -> Any:
    if name in ("app", "create_app"):
        from patchpr.api import app as app_module

        return getattr(app_module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
