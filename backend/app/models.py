from typing import Any, Literal
from pydantic import BaseModel, Field


TriggerSource = Literal["web", "cli", "ci", "legacy_sweep", "github"]
VerdictType = Literal["ALLOW", "QUARANTINE", "BLOCK"]
SeverityType = Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


class DetonateRequest(BaseModel):
    title: str = Field(default="Custom Detonation", max_length=120)
    trigger_source: TriggerSource = Field(default="web")
    input_type: Literal["manifest", "script", "package_bundle", "github_repo"] = Field(
        default="manifest"
    )
    manifest: str = Field(default="", description="requirements.txt or package.json")
    files: dict[str, str] = Field(
        default_factory=dict,
        description="Optional map of relative filenames to source contents",
    )
    scenario_id: str | None = Field(
        default=None, description="Optional built-in demo scenario ID"
    )
    github_url: str | None = Field(
        default=None,
        description="Public GitHub repo or PR URL (e.g. https://github.com/owner/repo)",
    )


class SandboxTelemetry(BaseModel):
    container_id: str
    image: str
    network_mode: str = "none"
    read_only_rootfs: bool = True
    memory_limit: str
    cpu_limit: str
    pids_limit: int
    timeout_seconds: int
    real_secrets_mounted: int = 0
    canary_traps_armed: int = 3
    exit_code: int
    oom_killed: bool = False
    timed_out: bool = False
    elapsed_ms: int
    destroyed: bool = True
    destroyed_at: str
    canary_hits: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    severity: SeverityType
    category: str
    title: str
    evidence: str
    compliance_tag: str = "SLSA / OWASP Supply-Chain"


class StepRecord(BaseModel):
    step: int
    phase: Literal["triage", "detonate", "observe", "retry", "verdict"]
    summary: str
    harness_code: str | None = None
    stdout: str | None = None
    stderr: str | None = None
    telemetry: SandboxTelemetry | None = None
    timestamp: str


class RemediationResult(BaseModel):
    patch_summary: str
    diff: str
    before_verdict: VerdictType
    after_verdict: VerdictType
    before_risk: int
    after_risk: int
    verified_safe: bool
    verification_stdout: str = ""
    verification_stderr: str = ""
    telemetry: SandboxTelemetry
    duration_ms: int


class DetonationReport(BaseModel):
    run_id: str
    status: Literal["running", "completed", "failed"]
    title: str
    trigger_source: TriggerSource
    vultr_region: str
    model_used: str
    started_at: str
    completed_at: str | None = None
    total_duration_ms: int | None = None
    verdict: VerdictType | None = None
    risk_score: int | None = None
    executive_summary: str | None = None
    containment_summary: str | None = None
    findings: list[Finding] = Field(default_factory=list)
    steps: list[StepRecord] = Field(default_factory=list)
    remediation: RemediationResult | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
