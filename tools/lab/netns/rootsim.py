#!/usr/bin/env python3
"""Throwaway TEST root for the lab: drives `hive root init` + `hive root appoint` on a pty.

Only for the disposable test box. The 24 words of this test root live in this process's
memory only (never printed, never written); the root is thrown away when the lab ends.
Prints one JSON line: {"root_public": "...", "badge_code": "HIVEBADGE1-..."}.

usage: rootsim.py <hive-cli binary> <HIVEAPPT1 code> <https server url>
"""
import json
import os
import pty
import re
import sys
import time


def run_pty(argv, answers, timeout=60):
    """Run argv on a pty; answers = [(regex on output so far, text to send)]. Returns output."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(argv[0], argv)
    out = b""
    pending = list(answers)
    end = time.time() + timeout
    while time.time() < end:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        out += chunk
        text = out.decode("utf-8", "replace")
        while pending and re.search(pending[0][0], text):
            os.write(fd, pending.pop(0)[1].encode())
    os.waitpid(pid, 0)
    return out.decode("utf-8", "replace")


def main():
    hive, appt, server = sys.argv[1:4]
    out = run_pty([hive, "--json", "root", "init"], [])
    m = re.search(r"\{.*\"words\".*\}", out)
    if not m:
        sys.exit("root init produced no JSON")
    init = json.loads(m.group(0))
    words = init.pop("words")
    out = run_pty(
        [hive, "--json", "root", "appoint", appt, "--server", server, "--years", "1"],
        [(r"\[y/N\]", "y\n"), (r"单词", words + "\n")],
    )
    del words
    m = re.search(r"\{\"code\":\"([^\"]+)\"\}", out)
    if not m:
        sys.exit("root appoint failed: " + out[-300:])
    print(json.dumps({"root_public": init["public_key"], "badge_code": m.group(1)}))


main()
