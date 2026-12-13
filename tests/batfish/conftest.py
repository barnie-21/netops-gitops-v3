"""Batfish fixtures + a Markdown report (build/batfish-report.md) for the PR comment.

Env:
  BATFISH_HOST        default localhost
  CANDIDATE_SNAPSHOT  default build/snapshot (this branch)
  BASE_SNAPSHOT       snapshot rendered from main; enables the differential test
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # tests/ -> import common
from common import ROOT  # noqa: E402

from pybatfish.client.session import Session  # noqa: E402

REPORT_FILE = ROOT / "build" / "batfish-report.md"
_results: list[tuple[str, str]] = []  # (test id, outcome)
_details: list[str] = []  # Markdown sections added by tests


@pytest.fixture(scope="session")
def bf() -> Session:
    s = Session(host=os.environ.get("BATFISH_HOST", "localhost"))
    s.set_network("netops3")
    s.init_snapshot(os.environ.get("CANDIDATE_SNAPSHOT", str(ROOT / "build" / "snapshot")),
                    name="candidate", overwrite=True)
    base = os.environ.get("BASE_SNAPSHOT")
    if base:
        s.init_snapshot(base, name="base", overwrite=True)
    s.set_snapshot("candidate")
    s.netops_has_base = bool(base)
    return s


@pytest.fixture(scope="session")
def report():
    """Tests call report('### title\\n...markdown...') to add detail to the PR comment."""
    return _details.append


def pytest_runtest_logreport(report):
    if report.when == "call" or (report.when == "setup" and report.outcome != "passed"):
        _results.append((report.nodeid.split("::", 1)[-1], report.outcome))


def pytest_sessionfinish(session, exitstatus):
    icon = {"passed": "✅", "failed": "❌", "skipped": "⏭️"}
    failed = sum(1 for _, o in _results if o == "failed")
    head = "## 🔒 Batfish pre-deployment verification\n\n"
    head += (f"**{failed} check(s) FAILED - merge blocked.**\n\n" if failed
             else f"**All {len(_results)} checks passed.**\n\n")
    rows = "| Check | Result |\n|---|---|\n" + "".join(
        f"| `{name}` | {icon.get(out, out)} {out} |\n" for name, out in _results)
    REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)
    REPORT_FILE.write_text(head + rows + "\n" + "\n\n".join(_details) + "\n", encoding="utf-8")
