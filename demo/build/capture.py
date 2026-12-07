"""Run the real proxy on localhost and write what happened to session.json.

    python3 demo/build/capture.py        (from the repo root, with Go installed; GOTOOLCHAIN=auto fetches the pinned toolchain)

Builds the four programs, starts the DEV-ONLY issuer, the sample tool server and the proxy on 127.0.0.1, runs the scripted
agent, reads the proxy's audit log, and runs the Go tests. The recorder replays the result as a terminal.
"""
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]


def main() -> None:
    env = dict(os.environ, GOTOOLCHAIN=os.environ.get("GOTOOLCHAIN", "auto"))
    out = {}
    with tempfile.TemporaryDirectory() as t:
        t = pathlib.Path(t)
        subprocess.run(["go", "build", "-o", str(t) + "/", "./cmd/..."], cwd=ROOT, env=env, check=True, timeout=600)
        audit = t / "audit.jsonl"
        procs = []
        try:
            procs.append(subprocess.Popen([t / "demo-issuer", "-listen", "127.0.0.1:8001", "-issuer-url", "http://127.0.0.1:8001"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            procs.append(subprocess.Popen([t / "toolserver", "-listen", "127.0.0.1:9101"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            time.sleep(1)
            procs.append(subprocess.Popen([t / "proxy", "-listen", "127.0.0.1:9100", "-upstream", "127.0.0.1:9101", "-jwks-url", "http://127.0.0.1:8001/.well-known/jwks.json",
                                           "-issuer", "http://127.0.0.1:8001", "-audit-log", str(audit)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            time.sleep(2)
            p = subprocess.run([t / "demo-agent", "-proxy", "127.0.0.1:9100", "-issuer", "http://127.0.0.1:8001"], capture_output=True, text=True, timeout=120)
            out["agent_output"] = p.stdout.rstrip().splitlines()
            out["agent_code"] = p.returncode
            out["audit"] = [json.loads(x) for x in audit.read_text().splitlines()]
        finally:
            for pr in procs:
                pr.terminate()
    for a in out["audit"]:
        a.pop("time", None)
    r = subprocess.run(["go", "test", "-race", "-count=1", "./..."], cwd=ROOT, env=env, capture_output=True, text=True, timeout=900)
    j = subprocess.run(["go", "test", "-count=1", "-json", "./..."], cwd=ROOT, env=env, capture_output=True, text=True, timeout=900)
    n = sum(1 for x in j.stdout.splitlines() if x.startswith("{") and json.loads(x).get("Action") == "pass" and json.loads(x).get("Test"))
    out["tests"] = {"passed": n, "code": r.returncode, "packages_ok": len(re.findall(r"^ok\s", r.stdout, re.M))}
    (ROOT / "demo" / "build" / "session.json").write_text(json.dumps(out, indent=1) + "\n")
    print("captured:", len(out["agent_output"]), "agent lines,", len(out["audit"]), "audit lines,", out["tests"])


if __name__ == "__main__":
    main()
