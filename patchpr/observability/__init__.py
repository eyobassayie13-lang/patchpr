"""Structured logging and Prometheus metrics (no third-party dependencies)."""

from patchpr.observability.logging import configure_logging
from patchpr.observability.metrics import METRICS, metrics_authorized, render_metrics

__all__ = ["METRICS", "configure_logging", "metrics_authorized", "render_metrics"]
