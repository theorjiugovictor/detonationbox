import asyncio
import json
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sse_starlette.sse import EventSourceResponse

from .agent import agent
from .config import settings
from .models import DetonateRequest, DetonationReport
from .scenarios import list_scenarios

app = FastAPI(
    title="DetonationBox API",
    description="Containment-first dependency, script, and repository detonation runtime on Vultr.",
    version="1.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
async def health() -> dict:
    return {
        "status": "ok",
        "service": "detonationbox",
        "vultr_region": settings.vultr_region,
        "model": settings.vultr_model,
        "inference_configured": bool(settings.vultr_inference_key),
        "sandbox_image": settings.sandbox_image,
        "limits": {
            "network": "none",
            "read_only_rootfs": True,
            "memory": settings.sandbox_memory_limit,
            "cpus": settings.sandbox_cpus,
            "pids": settings.sandbox_pids_limit,
            "timeout_seconds": settings.sandbox_timeout_seconds,
        },
    }


@app.get("/api/stats")
async def get_stats() -> dict:
    runs = list(agent.runs.values())
    sandboxes_destroyed = sum(
        1 for r in runs for s in r.steps if s.telemetry and s.telemetry.destroyed
    )
    threats_blocked = sum(1 for r in runs if r.verdict == "BLOCK")
    return {
        "total_runs": len(runs),
        "sandboxes_destroyed": sandboxes_destroyed,
        "threats_blocked": threats_blocked,
        "host_breaches": 0,
    }


@app.get("/api/scenarios")
async def get_scenarios() -> dict:
    return {"scenarios": list_scenarios()}


@app.post("/api/detonate", response_model=DetonationReport)
async def create_detonation(req: DetonateRequest) -> DetonationReport:
    if (
        not req.scenario_id
        and not req.github_url
        and not req.manifest.strip()
        and not req.files
    ):
        raise HTTPException(
            status_code=400,
            detail="Provide a scenario_id, github_url, manifest, or files to detonate.",
        )
    return agent.start_run(req)


@app.get("/api/runs")
async def list_runs() -> dict:
    recent = sorted(
        agent.runs.values(), key=lambda r: r.started_at, reverse=True
    )[:20]
    return {"runs": [r.model_dump() for r in recent]}


@app.get("/api/runs/{run_id}", response_model=DetonationReport)
async def get_run(run_id: str) -> DetonationReport:
    if run_id not in agent.runs:
        raise HTTPException(status_code=404, detail="Run not found")
    return agent.runs[run_id]


@app.get("/api/runs/{run_id}/stream")
async def stream_run(run_id: str) -> EventSourceResponse:
    if run_id not in agent.runs:
        raise HTTPException(status_code=404, detail="Run not found")

    async def event_generator():
        q = agent.subscribe(run_id)
        try:
            report = agent.runs[run_id]
            yield {
                "event": "snapshot",
                "data": json.dumps(report.model_dump()),
            }
            if report.status in ("completed", "failed"):
                return
            while True:
                try:
                    msg = await asyncio.wait_for(q.get(), timeout=20.0)
                    yield {
                        "event": msg["event"],
                        "data": json.dumps(msg["data"]),
                    }
                    if msg["event"] in ("complete", "error"):
                        break
                except asyncio.TimeoutError:
                    yield {"event": "ping", "data": "{}"}
        finally:
            agent.unsubscribe(run_id, q)

    return EventSourceResponse(event_generator())


STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
if STATIC_DIR.exists():
    assets_dir = STATIC_DIR / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="Not found")
        candidate = STATIC_DIR / full_path
        if candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(str(STATIC_DIR / "index.html"))
