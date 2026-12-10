"""Minimal thread-safe Prometheus metrics registry (text exposition format 0.0.4).

Each process (API replica, worker) keeps its own counters; Prometheus scrapes every process and
aggregates. Exposure is off unless PATCHPR_METRICS_TOKEN is set, and then requires
`Authorization: Bearer <token>`: per-tenant counters are business data.
"""

from __future__ import annotations

import hmac
import os
import threading
from collections.abc import Iterable, Sequence

_DEFAULT_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 300.0, 900.0)


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _labels(names: Sequence[str], values: Sequence[str], extra: str = "") -> str:
    parts = [f'{n}="{_escape(str(v))}"' for n, v in zip(names, values)]
    if extra:
        parts.append(extra)
    return "{" + ",".join(parts) + "}" if parts else ""


class _Metric:
    kind = ""

    def __init__(self, name: str, help_text: str, labelnames: Iterable[str] = ()) -> None:
        self.name, self.help, self.labelnames = name, help_text, tuple(labelnames)
        self._lock = threading.Lock()

    def _key(self, labels: dict[str, str]) -> tuple[str, ...]:
        if set(labels) != set(self.labelnames):
            raise ValueError(f"{self.name} expects labels {self.labelnames}, got {sorted(labels)}")
        return tuple(str(labels[n]) for n in self.labelnames)

    def header(self) -> list[str]:
        return [f"# HELP {self.name} {self.help}", f"# TYPE {self.name} {self.kind}"]


class Counter(_Metric):
    kind = "counter"

    def __init__(self, *a, **k) -> None:
        super().__init__(*a, **k)
        self._values: dict[tuple[str, ...], float] = {}

    def inc(self, amount: float = 1.0, **labels: str) -> None:
        if amount < 0:
            raise ValueError("counters only increase")
        key = self._key(labels)
        with self._lock:
            self._values[key] = self._values.get(key, 0.0) + amount

    def value(self, **labels: str) -> float:
        with self._lock:
            return self._values.get(self._key(labels), 0.0)

    def render(self) -> list[str]:
        with self._lock:
            items = sorted(self._values.items())
        return self.header() + [f"{self.name}{_labels(self.labelnames, k)} {v:g}" for k, v in items]


class Gauge(Counter):
    kind = "gauge"

    def add(self, amount: float, **labels: str) -> None:
        key = self._key(labels)
        with self._lock:
            self._values[key] = self._values.get(key, 0.0) + amount


class Histogram(_Metric):
    kind = "histogram"

    def __init__(self, *a, buckets: Sequence[float] = _DEFAULT_BUCKETS, **k) -> None:
        super().__init__(*a, **k)
        self.buckets = tuple(sorted(buckets))
        self._data: dict[tuple[str, ...], list[float]] = {}  # bucket counts..., sum, count

    def observe(self, value: float, **labels: str) -> None:
        key = self._key(labels)
        with self._lock:
            data = self._data.setdefault(key, [0.0] * (len(self.buckets) + 2))
            for i, bound in enumerate(self.buckets):
                if value <= bound:
                    data[i] += 1
            data[-2] += value
            data[-1] += 1

    def render(self) -> list[str]:
        with self._lock:
            items = sorted((k, list(v)) for k, v in self._data.items())
        lines = self.header()
        for key, data in items:
            for i, bound in enumerate(self.buckets):
                lines.append(f"{self.name}_bucket{_labels(self.labelnames, key, f'le=\"{bound:g}\"')} {data[i]:g}")
            lines.append(f"{self.name}_bucket{_labels(self.labelnames, key, 'le=\"+Inf\"')} {data[-1]:g}")
            lines.append(f"{self.name}_sum{_labels(self.labelnames, key)} {data[-2]:g}")
            lines.append(f"{self.name}_count{_labels(self.labelnames, key)} {data[-1]:g}")
        return lines


class Registry:
    def __init__(self) -> None:
        self.http_requests = Counter(
            "patchpr_http_requests_total", "HTTP requests by method, route template and status.",
            ("method", "route", "status"))
        self.http_duration = Histogram(
            "patchpr_http_request_duration_seconds", "HTTP request latency by route template.", ("route",))
        self.rate_limited = Counter(
            "patchpr_rate_limited_total", "Requests rejected by rate limiting.", ("scope",))
        self.db_busy = Counter(
            "patchpr_db_busy_total", "API requests answered 503 because no database connection became free.", ())
        self.jobs_finished = Counter(
            "patchpr_jobs_finished_total", "Migration jobs finished by final status and tenant.",
            ("status", "tenant"))
        self.job_duration = Histogram(
            "patchpr_job_duration_seconds", "Wall time a worker spent on one job.", ("status",))
        self.jobs_in_progress = Gauge(
            "patchpr_worker_jobs_in_progress", "Jobs currently being processed by this worker.")
        self.ai_tokens = Counter(
            "patchpr_ai_tokens_total", "AI tokens charged to tenant budgets.", ("tenant",))
        self.repo_verifications = Counter(
            "patchpr_repository_verifications_total", "Tenant repository ownership checks by result.",
            ("result",))

    def metrics(self) -> list[_Metric]:
        return [m for m in vars(self).values() if isinstance(m, _Metric)]


METRICS = Registry()


def render_metrics(registry: Registry = METRICS) -> str:
    lines: list[str] = []
    for metric in registry.metrics():
        lines.extend(metric.render())
    return "\n".join(lines) + "\n"


def metrics_token() -> str | None:
    token = (os.environ.get("PATCHPR_METRICS_TOKEN") or "").strip()
    return token or None


def metrics_authorized(authorization_header: str | None) -> bool | None:
    """None: metrics disabled (no token configured). Otherwise whether the bearer token matches."""
    token = metrics_token()
    if token is None:
        return None
    header = (authorization_header or "").strip()
    if not header.lower().startswith("bearer "):
        return False
    return hmac.compare_digest(header[7:].strip().encode(), token.encode())
