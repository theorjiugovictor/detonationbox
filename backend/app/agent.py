"""
Pattern A multi-step agent orchestrator powered by Vultr Serverless Inference.
Flow:
  1. Optional live GitHub repo / PR fetch (outside the air-gapped sandbox)
  2. Triage & plan -> generate targeted Python detonation harness
  3. Detonate inside isolated throwaway Docker sandbox on Vultr
  4. Observe real stdout/stderr/OOM/timeout/canary signals -> retry or deep-dive forensic pass
  5. Emit structured ALLOW / QUARANTINE / BLOCK verdict with OWASP / SLSA / CWE tags
"""

import asyncio
import json
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from openai import AsyncOpenAI

from .config import settings
from .github_fetch import fetch_github_target
from .models import (
    DetonateRequest,
    DetonationReport,
    Finding,
    StepRecord,
)
from .sandbox import run_in_sandbox
from .scenarios import SCENARIOS


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _extract_json(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
    if fence:
        cleaned = fence.group(1)
    else:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start : end + 1]
    return json.loads(cleaned)


class DetonationAgent:
    def __init__(self) -> None:
        self.client = AsyncOpenAI(
            base_url=settings.vultr_inference_base_url,
            api_key=settings.vultr_inference_key or "missing-key",
            timeout=45.0,
        )
        self.runs: dict[str, DetonationReport] = {}
        self.queues: dict[str, list[asyncio.Queue[dict[str, Any]]]] = {}

    def subscribe(self, run_id: str) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self.queues.setdefault(run_id, []).append(q)
        return q

    def unsubscribe(self, run_id: str, q: asyncio.Queue[dict[str, Any]]) -> None:
        if run_id in self.queues and q in self.queues[run_id]:
            self.queues[run_id].remove(q)

    async def _emit(self, run_id: str, event_type: str, payload: dict[str, Any]) -> None:
        for q in list(self.queues.get(run_id, [])):
            await q.put({"event": event_type, "data": payload})

    async def _call_llm(
        self,
        system_prompt: str,
        user_prompt: str,
        required_keys: tuple[str, ...] = (),
    ) -> tuple[dict[str, Any], str]:
        models_to_try = [
            settings.vultr_model,
            settings.vultr_fallback_model,
            "qwen3.8-flash-next",
        ]
        last_err: Exception | None = None
        for model in models_to_try:
            try:
                resp = await self.client.chat.completions.create(
                    model=model,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    temperature=0.1,
                    max_tokens=4096,
                    response_format={"type": "json_object"},
                    extra_body={"reasoning": {"effort": "low"}},
                )
                content = resp.choices[0].message.content or ""
                if not content.strip():
                    raise ValueError(f"Empty content from {model}")
                parsed = _extract_json(content)
                for rk in required_keys:
                    if rk not in parsed:
                        raise ValueError(f"Missing key '{rk}' in response from {model}")
                return parsed, model
            except Exception as e:
                last_err = e
        raise RuntimeError(f"Vultr Serverless Inference failed: {last_err}")

    def start_run(self, req: DetonateRequest) -> DetonationReport:
        run_id = uuid.uuid4().hex[:12]

        files = dict(req.files)
        manifest = req.manifest
        title = req.title
        trigger_source = req.trigger_source

        if req.github_url:
            title = f"GitHub: {req.github_url.strip()}"
            trigger_source = "github"
        elif req.scenario_id and req.scenario_id in SCENARIOS:
            sc = SCENARIOS[req.scenario_id]
            title = sc["name"]
            manifest = sc["manifest"]
            files = dict(sc["files"])
            trigger_source = req.trigger_source or sc["trigger_source"]
        elif manifest and "requirements.txt" not in files:
            files["requirements.txt"] = manifest

        report = DetonationReport(
            run_id=run_id,
            status="running",
            title=title,
            trigger_source=trigger_source,
            vultr_region=settings.vultr_region,
            model_used=settings.vultr_model,
            started_at=_utc_now(),
            metadata={
                "scenario_id": req.scenario_id,
                "github_url": req.github_url,
                "file_list": sorted(files.keys()),
                "manifest_preview": manifest[:500],
            },
        )
        self.runs[run_id] = report
        asyncio.create_task(self._execute(run_id, manifest, files, req.github_url))
        return report

    async def _add_step(self, run_id: str, step: StepRecord) -> None:
        report = self.runs[run_id]
        report.steps.append(step)
        await self._emit(run_id, "step", step.model_dump())

    async def _execute(
        self,
        run_id: str,
        manifest: str,
        files: dict[str, str],
        github_url: str | None = None,
    ) -> None:
        start = time.monotonic()
        report = self.runs[run_id]
        step_num = 0
        observations: list[dict[str, Any]] = []

        try:
            # Optional Step 0: Fetch public GitHub repo or PR files outside the air-gapped sandbox
            if github_url:
                gh_title, gh_manifest, gh_files = await fetch_github_target(github_url)
                report.title = gh_title
                manifest = gh_manifest
                files = gh_files
                report.metadata["file_list"] = sorted(files.keys())
                report.metadata["manifest_preview"] = manifest[:500]

            file_summary = "\n".join(
                f"--- FILE: {path} ---\n{content[:2500]}"
                for path, content in sorted(files.items())
            )

            # STEP 1: Triage & write initial detonation harness
            step_num += 1
            plan_sys = (
                "You are DetonationBox, a senior AppSec & runtime containment agent running on Vultr. "
                "Your job is to safely detonate untrusted dependencies, repos, and scripts inside an air-gapped Docker container. "
                "Files are placed in /tmp/work. Any local packages are under /tmp/work/packages/ or /tmp/work/. "
                "Return ONLY valid JSON with keys:\n"
                '  "triage_summary": string (1-2 crisp sentences naming the files/packages to detonate and what risks to probe),\n'
                '  "harness_code": string (self-contained Python 3.12 script that: '
                "1) scans all files in /tmp/work for hardcoded private keys, PEM blocks, API tokens, suspicious base64 strings, or unsafe exec/eval/subprocess/socket calls, "
                "2) if Python modules exist under /tmp/work/packages/, adds /tmp/work/packages to sys.path, imports them, and invokes their public functions "
                "inside try/except so behavioral side effects trigger and print cleanly)."
            )
            plan_user = (
                f"Trigger source: {report.trigger_source}\n"
                f"Manifest:\n{manifest}\n\n"
                f"Workspace files:\n{file_summary}"
            )

            plan, model_used = await self._call_llm(
                plan_sys, plan_user, required_keys=("triage_summary", "harness_code")
            )
            report.model_used = model_used
            harness_code = plan.get("harness_code", "print('No harness generated')")

            await self._add_step(
                run_id,
                StepRecord(
                    step=step_num,
                    phase="triage",
                    summary=plan.get("triage_summary", "Triaged target and generated detonation harness."),
                    harness_code=harness_code,
                    timestamp=_utc_now(),
                ),
            )

            # STEP 2..N: Detonate -> Observe -> Optional Follow-up / Retry
            current_harness = harness_code
            for iteration in range(1, settings.max_agent_steps + 1):
                step_num += 1
                sb = await run_in_sandbox(files=files, harness_code=current_harness)
                tel = sb.telemetry

                obs = {
                    "iteration": iteration,
                    "exit_code": tel.exit_code,
                    "oom_killed": tel.oom_killed,
                    "timed_out": tel.timed_out,
                    "canary_hits": tel.canary_hits,
                    "elapsed_ms": tel.elapsed_ms,
                    "stdout": sb.stdout[:3000],
                    "stderr": sb.stderr[:2000],
                }
                observations.append(obs)

                det_summary = (
                    f"Sandbox {tel.container_id} executed in {tel.elapsed_ms}ms "
                    f"(exit={tel.exit_code}, oom={tel.oom_killed}, timeout={tel.timed_out}, "
                    f"canary_hits={len(tel.canary_hits)}). Container destroyed."
                )
                await self._add_step(
                    run_id,
                    StepRecord(
                        step=step_num,
                        phase="detonate",
                        summary=det_summary,
                        harness_code=current_harness,
                        stdout=sb.stdout,
                        stderr=sb.stderr,
                        telemetry=tel,
                        timestamp=_utc_now(),
                    ),
                )

                if iteration >= settings.max_agent_steps:
                    break

                follow_sys = (
                    "You are DetonationBox analyzing real sandbox detonation results. "
                    "Decide if you need ONE follow-up sandbox run (for example: if the previous harness was OOM-killed "
                    "or timed out before finishing static key/PEM/base64 inspection, write a safe static forensic script "
                    "that inspects the source without calling the memory-bomb or infinite-loop function; or if the harness had a syntax/import error, fix and retry). "
                    "If you already have complete evidence, set need_followup=false. "
                    "Return ONLY valid JSON with keys:\n"
                    '  "need_followup": boolean,\n'
                    '  "reason": string,\n'
                    '  "followup_harness_code": string (empty if need_followup is false)'
                )
                follow_user = (
                    f"Workspace files:\n{file_summary}\n\n"
                    f"Observations so far:\n{json.dumps(observations, indent=2)}"
                )
                decision, _ = await self._call_llm(follow_sys, follow_user)
                if not decision.get("need_followup") or not decision.get("followup_harness_code"):
                    break

                step_num += 1
                current_harness = decision["followup_harness_code"]
                await self._add_step(
                    run_id,
                    StepRecord(
                        step=step_num,
                        phase="retry",
                        summary=decision.get("reason", "Running follow-up forensic sandbox pass."),
                        harness_code=current_harness,
                        timestamp=_utc_now(),
                    ),
                )

            # FINAL STEP: Structured Security Verdict
            verdict_sys = (
                "You are DetonationBox issuing the final security verdict based ONLY on real sandbox evidence. "
                "Be strict: any canary credential access, OOM kill, hard timeout, blocked malicious egress, destructive write/delete attempt, "
                "or embedded hardcoded private key MUST produce verdict='BLOCK' and risk_score >= 85. "
                "Clean packages/repos with zero violations produce verdict='ALLOW' and risk_score <= 15. "
                "Use standard universal security compliance tags such as 'SLSA Supply-Chain', 'CWE-798 Hardcoded Key', "
                "'CWE-400 Resource Exhaustion', 'OWASP A08 Integrity', or 'CIS Container Isolation'. "
                "Report findings ONLY about the inspected target files/packages, never about internal harness syntax retries. "
                "Return ONLY valid JSON with keys:\n"
                '  "verdict": "ALLOW" | "QUARANTINE" | "BLOCK",\n'
                '  "risk_score": integer (0-100),\n'
                '  "executive_summary": string (2-3 crisp sentences summarizing what was tested and why it passed or was blocked),\n'
                '  "containment_summary": string (1-2 sentences proving how the Vultr sandbox contained any hostile action),\n'
                '  "findings": array of objects, each with {"severity": "INFO"|"LOW"|"MEDIUM"|"HIGH"|"CRITICAL", '
                '"category": string, "title": string, "evidence": string, "compliance_tag": string}'
            )
            verdict_user = (
                f"Run title: {report.title}\n"
                f"Trigger: {report.trigger_source}\n"
                f"Observations:\n{json.dumps(observations, indent=2)}"
            )
            verdict_data, _ = await self._call_llm(
                verdict_sys, verdict_user, required_keys=("verdict", "risk_score", "executive_summary")
            )

            findings = []
            for f in verdict_data.get("findings", []):
                try:
                    findings.append(Finding(**f))
                except Exception:
                    pass

            verdict = verdict_data.get("verdict", "QUARANTINE")
            risk_score = int(verdict_data.get("risk_score", 50))

            # Deterministic containment backstop: never allow a run that triggered hard containment violations
            hard_violation = any(
                o["oom_killed"] or o["timed_out"] or len(o["canary_hits"]) > 0
                for o in observations
            )
            if hard_violation:
                verdict = "BLOCK"
                risk_score = max(risk_score, 90)

            report.verdict = verdict
            report.risk_score = risk_score
            report.executive_summary = verdict_data.get("executive_summary", "")
            report.containment_summary = verdict_data.get("containment_summary", "")
            report.findings = findings
            report.status = "completed"
            report.completed_at = _utc_now()
            report.total_duration_ms = int((time.monotonic() - start) * 1000)

            step_num += 1
            await self._add_step(
                run_id,
                StepRecord(
                    step=step_num,
                    phase="verdict",
                    summary=f"Final verdict: {report.verdict} (Risk score {report.risk_score}/100).",
                    timestamp=_utc_now(),
                ),
            )
            await self._emit(run_id, "complete", report.model_dump())
        except Exception as exc:
            report.status = "failed"
            report.completed_at = _utc_now()
            report.total_duration_ms = int((time.monotonic() - start) * 1000)
            report.executive_summary = f"Detonation failed: {exc}"
            await self._emit(run_id, "error", {"error": str(exc), "report": report.model_dump()})


agent = DetonationAgent()
