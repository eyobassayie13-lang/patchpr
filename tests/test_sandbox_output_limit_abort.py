"""Regression tests for F821 in _BoundedStreamBuffer.append (`was_exceed` NameError).

The NameError was raised inside the drain thread and swallowed there, so the early-abort path
(abort_event -> on_abort -> terminate) never fired on an output flood: the sandbox only failed
afterwards (or at the timeout) via `capture.limit_exceeded`.
"""

import sys
import time

from patchpr.sandbox.executor import _BoundedStreamBuffer, _stream_popen_process


def test_append_signals_the_limit_exactly_once_without_raising():
    buffer = _BoundedStreamBuffer(max_captured_bytes=256, max_total_bytes=1024)
    assert buffer.append(b"a" * 1000) is False
    assert buffer.append(b"b" * 100) is True  # crosses max_total_bytes: signal abort once
    assert buffer.append(b"c" * 100) is False  # already exceeded: no second signal
    assert buffer.limit_exceeded is True
    assert buffer.truncated is True
    assert buffer.total_emitted_bytes == 1200


# Floods stdout forever and survives a closed pipe, so only an explicit kill ends it.
_FLOOD = (
    "import sys, time\n"
    "while True:\n"
    "    try:\n"
    "        sys.stdout.buffer.write(b'x' * 65536)\n"
    "        sys.stdout.buffer.flush()\n"
    "    except Exception:\n"
    "        time.sleep(0.05)\n"
)


def test_output_flood_triggers_early_kill_not_timeout():
    aborts: list[int] = []
    started = time.monotonic()
    returncode, output, timed_out, limit_exceeded = _stream_popen_process(
        [sys.executable, "-c", _FLOOD],
        shell=False,
        timeout=20,
        max_captured_bytes=1024,
        max_total_output_bytes=256 * 1024,
        on_abort=lambda: aborts.append(1),
    )
    elapsed = time.monotonic() - started

    assert aborts == [1], "early-abort path must fire once when output exceeds max_total_bytes"
    assert limit_exceeded is True
    assert timed_out is False
    assert returncode != 0
    assert "LIMIT EXCEEDED" in output
    assert elapsed < 10, f"flood should be killed promptly, took {elapsed:.1f}s"
