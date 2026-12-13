"""Arista eAPI client for v3 deployments.

v3 deploys the full rendered EOS config through an EOS *configuration session*:
  load     configure session <name> / rollback clean-config / <every config line>   (nothing applied yet)
  diff     show session-config named <name> diffs
  commit   commit timer hh:mm:ss  -> applied, but EOS reverts by itself unless confirmed in time
  confirm  configure session <name> commit   (ONE command)     -> made permanent
  abort    configure session <name> abort    (ONE command)     -> pending change thrown away
(Verified on cEOS 4.36.2F: an unconfirmed commit timer reverts the router by itself.)
A checkpoint file (flash:pre-deploy.cfg) + `configure replace` stays as the last-resort rollback.
"""
from __future__ import annotations

import os

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)  # lab: self-signed certs

CHECKPOINT = "flash:pre-deploy.cfg"


class EapiError(RuntimeError):
    pass


def run(host: str, cmds: list[str], fmt: str = "text", timeout: int = 120) -> list:
    r = requests.post(
        f"https://{host}/command-api",
        json={"jsonrpc": "2.0", "method": "runCmds", "id": "netops3",
              "params": {"version": 1, "cmds": ["enable", *cmds], "format": fmt}},
        auth=(os.environ.get("NETCONF_USER") or "admin", os.environ.get("NETCONF_PASS") or "admin"),
        verify=False, timeout=timeout,
    )
    r.raise_for_status()
    body = r.json()
    if "error" in body:
        data = body["error"].get("data", [])
        detail = next((d.get("errors") for d in data if isinstance(d, dict) and d.get("errors")), "")
        raise EapiError(f"{host}: {body['error'].get('message')} {detail}"[:800])
    return body["result"][1:]


def config_lines(text: str) -> list[str]:
    """Rendered config -> eAPI commands (drop comments, blank lines and 'end')."""
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("!") or s == "end":
            continue
        out.append(s)
    return out


def checkpoint(host: str) -> None:
    run(host, [f"copy running-config {CHECKPOINT}"])


def rollback(host: str) -> None:
    run(host, [f"configure replace {CHECKPOINT}"])


def save(host: str) -> None:
    run(host, ["copy running-config startup-config"])


def load_session(host: str, session: str, config_text: str) -> None:
    run(host, [f"configure session {session}", "rollback clean-config", *config_lines(config_text), "end"])


def session_diff(host: str, session: str) -> str:
    return run(host, [f"show session-config named {session} diffs"])[0].get("output", "")


def commit_timer(host: str, session: str, seconds: int) -> None:
    h, rem = divmod(seconds, 3600)
    run(host, [f"configure session {session}", f"commit timer {h:02d}:{rem // 60:02d}:{rem % 60:02d}"])


def confirm(host: str, session: str) -> None:
    # One line. Entering the session first fails: after `commit timer` it is already "completed".
    run(host, [f"configure session {session} commit"])


def abort(host: str, session: str) -> None:
    run(host, [f"configure session {session} abort"])
