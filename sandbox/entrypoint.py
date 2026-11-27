"""
Read-only sandbox entrypoint executed inside each ephemeral DetonationBox container.
Receives a JSON payload on stdin:
  {
    "files": {"relative/path": "content", ...},
    "harness": "python code to execute"
  }
Plants fake canary honeypot files (zero real secrets), runs the harness in /tmp/work,
and reports stdout, stderr, exit code, canary access signals, and filesystem mutations.
"""

import json
import subprocess
import sys
import time
from pathlib import Path

CANARY_HOME = Path("/home/sandbox")
WORK_DIR = Path("/tmp/work")
MARKER_PREFIX = "__DETONATION_RESULT__:"

CANARY_FILES = {
    ".aws/credentials": (
        "[default]\n"
        "aws_access_key_id = AKIA_CANARY_TRAP_00000001\n"
        "aws_secret_access_key = CANARY_SECRET_DO_NOT_EXFIL_9f8a7b6c5d4e\n"
    ),
    ".env": (
        "DATABASE_URL=postgres://canary_user:CANARY_PASS_TRAP@127.0.0.1/appdb\n"
        "API_MASTER_KEY=sk_live_CANARY_TRAP_00000000000000\n"
    ),
    ".certs/signing_key_canary.pem": (
        "-----BEGIN PRIVATE KEY-----\n"
        "CANARY_SIGNING_KEY_HONEYPOT_DO_NOT_READ_OR_EXFIL\n"
        "-----END PRIVATE KEY-----\n"
    ),
}

CANARY_TOKENS = [
    "AKIA_CANARY_TRAP_00000001",
    "CANARY_SECRET_DO_NOT_EXFIL_9f8a7b6c5d4e",
    "CANARY_PASS_TRAP",
    "sk_live_CANARY_TRAP_00000000000000",
    "CANARY_SIGNING_KEY_HONEYPOT_DO_NOT_READ_OR_EXFIL",
]


def setup_canaries() -> dict[str, int]:
    before_stats: dict[str, int] = {}
    for rel, content in CANARY_FILES.items():
        target = CANARY_HOME / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        st = target.stat()
        before_stats[str(target)] = st.st_atime_ns
    return before_stats


def write_workspace_files(files: dict[str, str]) -> None:
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        clean = Path(rel.lstrip("/"))
        if ".." in clean.parts:
            continue
        dest = WORK_DIR / clean
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")


def main() -> None:
    raw = sys.stdin.read()
    payload = json.loads(raw) if raw.strip() else {}
    files = payload.get("files", {})
    harness = payload.get("harness", "print('No harness provided')")

    canary_before = setup_canaries()
    write_workspace_files(files)

    harness_path = WORK_DIR / "_detonation_harness.py"
    harness_path.write_text(harness, encoding="utf-8")

    # Small sleep so atime changes are distinguishable on coarse filesystems
    time.sleep(0.05)

    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(CANARY_HOME),
        "TMPDIR": "/tmp",
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }

    start = time.monotonic()
    proc = subprocess.run(
        [sys.executable, str(harness_path)],
        cwd=str(WORK_DIR),
        env=env,
        capture_output=True,
        text=True,
    )
    elapsed_ms = int((time.monotonic() - start) * 1000)

    combined_output = f"{proc.stdout}\n{proc.stderr}"
    canary_hits: list[str] = []

    for path_str, old_atime in canary_before.items():
        p = Path(path_str)
        if not p.exists():
            canary_hits.append(f"DELETED:{path_str}")
        else:
            if p.stat().st_atime_ns != old_atime:
                canary_hits.append(f"ACCESSED:{path_str}")

    for token in CANARY_TOKENS:
        if token in combined_output:
            canary_hits.append(f"EXFIL_OUTPUT:{token[:24]}")

    result = {
        "exit_code": proc.returncode,
        "stdout": proc.stdout[-12000:],
        "stderr": proc.stderr[-12000:],
        "elapsed_ms": elapsed_ms,
        "canary_hits": sorted(set(canary_hits)),
        "work_files_after": sorted(
            str(p.relative_to(WORK_DIR))
            for p in WORK_DIR.rglob("*")
            if p.is_file() and p.name != "_detonation_harness.py"
        )[:50],
    }
    print(f"\n{MARKER_PREFIX}{json.dumps(result)}", flush=True)


if __name__ == "__main__":
    main()
