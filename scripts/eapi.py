"""Send commands to Arista routers through eAPI (the router's built-in HTTPS API).

The deploy uses EOS configuration sessions:
  load_session   put the new config in a draft (nothing changes yet)
  commit_timer   apply the draft; the router undoes it by itself if not confirmed in time
  confirm        keep the change
  abort          throw the change away
A checkpoint file is the last-resort backup.
"""
import os

import requests
import urllib3

urllib3.disable_warnings()  # the lab routers use self-signed certificates

USER = os.environ.get("NETCONF_USER") or "admin"
PASSWORD = os.environ.get("NETCONF_PASS") or "admin"
CHECKPOINT = "flash:pre-deploy.cfg"


def run(host, commands, fmt="text"):
    """Run CLI commands on one router and return the results."""
    request = {"jsonrpc": "2.0", "method": "runCmds", "id": 1,
               "params": {"version": 1, "cmds": ["enable", *commands], "format": fmt}}
    reply = requests.post(f"https://{host}/command-api", json=request, auth=(USER, PASSWORD),
                          verify=False, timeout=120).json()
    if "error" in reply:
        raise RuntimeError(f"{host}: {reply['error']['message']}")
    return reply["result"][1:]  # drop the result of "enable"


def checkpoint(host):
    run(host, [f"copy running-config {CHECKPOINT}"])


def rollback(host):
    run(host, [f"configure replace {CHECKPOINT}"])


def save(host):
    run(host, ["copy running-config startup-config"])


def load_session(host, session, config):
    """Load a full config into a session. 'rollback clean-config' makes it replace, not merge."""
    lines = [line.strip() for line in config.splitlines()]
    lines = [line for line in lines if line and not line.startswith("!") and line != "end"]
    run(host, [f"configure session {session}", "rollback clean-config", *lines, "end"])


def commit_timer(host, session, seconds):
    minutes, secs = divmod(seconds, 60)
    run(host, [f"configure session {session}", f"commit timer 00:{minutes:02d}:{secs:02d}"])


def confirm(host, session):
    run(host, [f"configure session {session} commit"])  # must be ONE command


def abort(host, session):
    run(host, [f"configure session {session} abort"])  # must be ONE command
