"""Tests for aegis_ai.config_logging."""

import logging
import subprocess
import sys
from textwrap import dedent

import pytest

from aegis_ai import SuppressThirdPartyTracebackFilter


def _record_with_exc_info(name: str) -> logging.LogRecord:
    try:
        raise ValueError("expected")
    except ValueError:
        exc_info = sys.exc_info()
    r = logging.LogRecord(
        name=name,
        level=logging.ERROR,
        pathname="p",
        lineno=1,
        msg="m",
        args=(),
        exc_info=None,
    )
    r.exc_info = exc_info
    return r


def test_suppress_traceback_filter_clears_requests_gssapi_when_not_debug():
    f = SuppressThirdPartyTracebackFilter(show_tracebacks=False)
    r = _record_with_exc_info("requests_gssapi.gssapi_")
    assert r.exc_info is not None
    assert f.filter(r) is True
    assert r.exc_info is None
    assert getattr(r, "exc_text", None) is None


def test_suppress_traceback_filter_keeps_exc_info_at_debug():
    f = SuppressThirdPartyTracebackFilter(show_tracebacks=True)
    r = _record_with_exc_info("requests_gssapi.gssapi_")
    assert f.filter(r) is True
    assert r.exc_info is not None


def test_suppress_traceback_filter_does_not_touch_aegis_loggers():
    f = SuppressThirdPartyTracebackFilter(show_tracebacks=False)
    r = _record_with_exc_info("aegis_ai.toolsets")
    assert f.filter(r) is True
    assert r.exc_info is not None


@pytest.mark.parametrize(
    "name",
    ("gssapi", "gssapi.sec_contexts"),
)
def test_suppress_traceback_filter_clears_gssapi_family(name: str):
    f = SuppressThirdPartyTracebackFilter(show_tracebacks=False)
    r = _record_with_exc_info(name)
    assert f.filter(r) is True
    assert r.exc_info is None


def test_config_logging_falls_back_without_pytest():
    """Regression test: aegis must run without pytest (a dev-only dependency).

    aegis_ai/__init__.py used to import _pytest internals unconditionally,
    which crashed the ``aegis`` console script on runtime-only installs
    (``pip install aegis-ai``) with ``ModuleNotFoundError: No module named
    '_pytest'``.
    """
    code = dedent(
        """
        import sys

        # simulate a runtime-only install where pytest is not present:
        # a None entry in sys.modules makes any subsequent import fail
        for mod in ("pytest", "_pytest", "_pytest._io", "_pytest.logging"):
            sys.modules[mod] = None

        import aegis_ai
        from aegis_ai_cli.main import aegis_cli  # noqa: F401  (console script import path)

        assert aegis_ai._PYTEST_FORMATTER_AVAILABLE is False
        aegis_ai.config_logging()  # must not raise; falls back to plain Formatter
        print("ok")
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "ok" in result.stdout
