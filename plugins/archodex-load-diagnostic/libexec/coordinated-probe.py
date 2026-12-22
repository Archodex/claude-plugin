#!/usr/bin/env python3
"""Disposable startup comparison: stop a coordinated collector at BPF load."""

import json
import os
import re
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
import time


STAGE = re.compile(rb"archodex-startup-stage:[a-z0-9-]+")
DEADLINE = int(os.environ.get("ARCHODEX_PROBE_DEADLINE", "23"))


def terminate_group(process):
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=2)
    finally:
        # The supervisor can exit before its collector child. The isolated
        # process group must not survive this diagnostic hook.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def main():
    agent_path = sys.argv[1]
    root = subprocess.Popen(["sleep", "35"], stdout=subprocess.DEVNULL)
    parent, child = socket.socketpair()
    stages = []
    agent = None
    loaded = False
    try:
        with tempfile.TemporaryDirectory(prefix="archodex-coordinated-") as state:
            environment = {
                "PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "RUST_LOG": "info",
                "ARCHODEX_SECRET_VALUES_HASH_SALT": "0123456789abcdef0123456789abcdef",
                "ARCHODEX_AGENT_STATUS_PATH": state + "/status.sock",
                "ARCHODEX_CLOUD_CLAUDE": "1",
                "ARCHODEX_PASSIVE_ROOT_PID": str(root.pid),
                "ARCHODEX_CLOUD_COORDINATOR_PID": str(os.getpid()),
                "ARCHODEX_PROTECT_FD": str(child.fileno()),
                "ARCHODEX_PROTECT_BACKEND": "sk-msg",
            }
            agent = subprocess.Popen(
                [
                    agent_path, "--protect", "on", "--event-format", "otel",
                    "--event-batch-size", "1", "--event-flush-interval", "1",
                    "--otel-encoding", "json", "--log-format", "plain",
                    "--log-stderr-level", "info", "--event-file",
                    state + "/trace.ndjson", "--instance-lock-path",
                    state + "/agent.lock",
                ],
                env=environment,
                pass_fds=(child.fileno(),),
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            child.close()
            agent.stdin.write(json.dumps({"endpoint": None, "headers": ""}).encode() + b"\n")
            agent.stdin.close()
            selector = selectors.DefaultSelector()
            selector.register(agent.stderr, selectors.EVENT_READ)
            pending = b""
            until = time.monotonic() + DEADLINE
            print("ARCHODEX_COORDINATED_BEGIN", flush=True)
            while time.monotonic() < until and not loaded:
                ready = selector.select(max(0, until - time.monotonic()))
                if not ready:
                    break
                chunk = os.read(agent.stderr.fileno(), 65536)
                if not chunk:
                    break
                pending += chunk
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    line = line.strip()
                    if STAGE.fullmatch(line) and len(stages) < 60:
                        stage = line.decode("ascii")
                        stages.append(stage)
                        if stage == "archodex-startup-stage:bpf-kernel-loaded":
                            loaded = True
                            break
                if len(pending) > 262144:
                    pending = pending[-4096:]
            print("\n".join(stages), flush=True)
            print("ARCHODEX_COORDINATED_LOADED=" + str(int(loaded)), flush=True)
            print("ARCHODEX_COORDINATED_LAST=" + (stages[-1] if stages else "none"), flush=True)
            print("ARCHODEX_COORDINATED_PRESTOP_EXIT=" + str(agent.poll()), flush=True)
            terminate_group(agent)
    finally:
        if agent is not None:
            terminate_group(agent)
        parent.close()
        child.close()
        if root.poll() is None:
            root.terminate()
        root.wait(timeout=2)


if __name__ == "__main__":
    main()
