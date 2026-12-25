#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Run a command on a pseudo-terminal and answer its secret prompt from a file.

Some command line tools only accept a PIN interactively or as an argument.
Passing a PIN as an argument exposes it in the process list and shell history,
so this helper types it at the prompt instead.

Usage:
    answer-prompt.py --secret-file FILE [--prompt REGEX] -- command [args...]

The secret is sent only after the prompt has been seen, so that it is typed
while terminal echo is already off. Any accidental echo of the secret is
removed from the relayed output. Exit status is that of the command.
"""
import argparse
import os
import pty
import re
import select
import signal
import sys
import time


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--secret-file", required=True)
    parser.add_argument("--prompt", default=r"[Ee]nter .*password: ?")
    parser.add_argument("--timeout", type=float, default=300.0,
                        help="seconds without any output after which the command is stopped")
    parser.add_argument("--settle", type=float, default=1.0,
                        help="seconds to wait after the prompt before typing, so that echo is off")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("no command given")

    with open(args.secret_file, "r", encoding="utf-8") as handle:
        secret = handle.read().strip()
    if not secret:
        print("answer-prompt: secret file is empty", file=sys.stderr)
        return 2
    prompt = re.compile(args.prompt.encode())
    secret_bytes = secret.encode()

    pid, master = pty.fork()
    if pid == 0:
        os.execvp(command[0], command)

    seen = b""
    answered = False
    timed_out = False
    out = sys.stdout.buffer
    while True:
        ready, _, _ = select.select([master], [], [], args.timeout)
        if not ready:
            print("answer-prompt: timed out waiting for output", file=sys.stderr)
            timed_out = True
            break
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        out.write(chunk.replace(secret_bytes, b"<hidden>"))
        out.flush()
        if not answered:
            seen = (seen + chunk)[-4096:]
            if prompt.search(seen):
                # The tool prints its prompt just before it switches echo off.
                time.sleep(args.settle)
                os.write(master, secret_bytes + b"\n")
                answered = True

    if timed_out:
        # The command may sit at another prompt and ignore a polite request to stop.
        os.close(master)
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + 10
        while os.waitpid(pid, os.WNOHANG) == (0, 0):
            if time.monotonic() > deadline:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
                break
            time.sleep(0.2)
        return 4
    _, status = os.waitpid(pid, 0)
    if not answered:
        print("answer-prompt: the prompt never appeared", file=sys.stderr)
        return 3
    return os.waitstatus_to_exitcode(status)


if __name__ == "__main__":
    sys.exit(main())
