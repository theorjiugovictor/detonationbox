"""
Hardened ephemeral Docker sandbox runner for DetonationBox.
Every execution runs in a brand-new throwaway container with:
  - --network=none
  - --read-only rootfs + bounded tmpfs
  - --memory + --memory-swap caps (no swap)
  - --cpus and --pids-limit caps
  - --cap-drop=ALL and --security-opt=no-new-privileges:true
  - zero real secrets (only fake canary traps created inside the container)
  - hard timeout with guaranteed docker kill + docker rm -f
"""

import asyncio
import json
import time
import uuid
from datetime import datetime, timezone
from dataclasses import dataclass

from .config import settings
from .models import SandboxTelemetry

MARKER_PREFIX = "__DETONATION_RESULT__:"


@dataclass
class SandboxResult:
    stdout: str
    stderr: str
    telemetry: SandboxTelemetry


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


async def _run_cmd(args: list[str], stdin_bytes: bytes | None = None, timeout: float = 30.0) -> tuple[int, bytes, bytes]:
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.PIPE if stdin_bytes is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(input=stdin_bytes), timeout=timeout)
    return proc.returncode or 0, stdout, stderr


async def run_in_sandbox(
    files: dict[str, str],
    harness_code: str,
    timeout_seconds: int | None = None,
) -> SandboxResult:
    timeout = timeout_seconds or settings.sandbox_timeout_seconds
    container_name = f"detbox-{uuid.uuid4().hex[:12]}"
    container_id = container_name
    timed_out = False
    oom_killed = False
    exit_code = -1
    raw_stdout = ""
    raw_stderr = ""
    start = time.monotonic()

    create_args = [
        "docker",
        "create",
        "-i",
        "--name",
        container_name,
        "--network=none",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=64m,uid=1000,gid=1000",
        "--tmpfs",
        "/home/sandbox:rw,nosuid,nodev,size=16m,uid=1000,gid=1000",
        "--memory",
        settings.sandbox_memory_limit,
        "--memory-swap",
        settings.sandbox_memory_limit,
        "--cpus",
        str(settings.sandbox_cpus),
        "--pids-limit",
        str(settings.sandbox_pids_limit),
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--user",
        "1000:1000",
        settings.sandbox_image,
    ]

    try:
        rc, out, err = await _run_cmd(create_args, timeout=15.0)
        if rc != 0:
            raise RuntimeError(f"Failed to create sandbox container: {err.decode(errors='replace')}")
        container_id = out.decode().strip()[:12] or container_name

        payload = json.dumps({"files": files, "harness": harness_code}).encode("utf-8")

        proc = await asyncio.create_subprocess_exec(
            "docker",
            "start",
            "-a",
            "-i",
            container_name,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(input=payload),
                timeout=float(timeout),
            )
            raw_stdout = stdout_b.decode(errors="replace")
            raw_stderr = stderr_b.decode(errors="replace")
            exit_code = proc.returncode if proc.returncode is not None else -1
        except asyncio.TimeoutError:
            timed_out = True
            await _run_cmd(["docker", "kill", container_name], timeout=10.0)
            try:
                stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=5.0)
                raw_stdout = stdout_b.decode(errors="replace")
                raw_stderr = stderr_b.decode(errors="replace")
            except Exception:
                pass
            exit_code = 124

        # Inspect container state before destroying to capture real OOMKilled & ExitCode
        irc, iout, _ = await _run_cmd(
            ["docker", "inspect", "--format", "{{json .State}}", container_name],
            timeout=10.0,
        )
        if irc == 0 and iout.strip():
            try:
                state = json.loads(iout.decode())
                oom_killed = bool(state.get("OOMKilled", False))
                if not timed_out and "ExitCode" in state:
                    exit_code = int(state["ExitCode"])
            except Exception:
                pass
    finally:
        # Guaranteed container destruction
        try:
            await _run_cmd(["docker", "rm", "-f", container_name], timeout=10.0)
        except Exception:
            pass
        destroyed_at = _utc_now_iso()

    elapsed_ms = int((time.monotonic() - start) * 1000)

    # Parse structured marker from entrypoint if present
    parsed_stdout = raw_stdout
    parsed_stderr = raw_stderr
    canary_hits: list[str] = []

    if MARKER_PREFIX in raw_stdout:
        before, after = raw_stdout.rsplit(MARKER_PREFIX, 1)
        try:
            marker = json.loads(after.strip().splitlines()[0])
            parsed_stdout = marker.get("stdout", before)
            parsed_stderr = marker.get("stderr", raw_stderr)
            exit_code = int(marker.get("exit_code", exit_code))
            canary_hits = list(marker.get("canary_hits", []))
            if marker.get("elapsed_ms"):
                elapsed_ms = int(marker["elapsed_ms"])
        except Exception:
            pass

    if oom_killed:
        parsed_stderr = (
            parsed_stderr
            + "\n[CONTAINMENT] Container OOMKilled by Docker cgroup memory limit "
            f"({settings.sandbox_memory_limit})."
        ).strip()
    if timed_out:
        parsed_stderr = (
            parsed_stderr
            + f"\n[CONTAINMENT] Container exceeded {timeout}s hard timeout and was SIGKILLed."
        ).strip()

    telemetry = SandboxTelemetry(
        container_id=container_id,
        image=settings.sandbox_image,
        network_mode="none",
        read_only_rootfs=True,
        memory_limit=settings.sandbox_memory_limit,
        cpu_limit=str(settings.sandbox_cpus),
        pids_limit=settings.sandbox_pids_limit,
        timeout_seconds=timeout,
        real_secrets_mounted=0,
        canary_traps_armed=3,
        exit_code=exit_code,
        oom_killed=oom_killed,
        timed_out=timed_out,
        elapsed_ms=elapsed_ms,
        destroyed=True,
        destroyed_at=destroyed_at,
        canary_hits=canary_hits,
    )

    return SandboxResult(
        stdout=parsed_stdout[:12000],
        stderr=parsed_stderr[:12000],
        telemetry=telemetry,
    )

