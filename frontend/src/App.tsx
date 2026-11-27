import React, { useEffect, useState } from "react";
import {
  ArrowLeft,
  ArrowRight,
  Check,
  ChevronDown,
  ChevronRight,
  Clock,
  Code2,
  Copy,
  Download,
  FileCode2,
  GitBranch,
  Layers,
  Loader2,
  Lock,
  Play,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
} from "lucide-react";
import SolarBackdrop from "./SolarBackdrop";

interface Scenario {
  id: string;
  name: string;
  badge: string;
  trigger_source: "web" | "cli" | "ci" | "legacy_sweep" | "github";
  description: string;
  manifest: string;
  file_count: number;
}

interface SandboxTelemetry {
  container_id: string;
  image: string;
  network_mode: string;
  read_only_rootfs: boolean;
  memory_limit: string;
  cpu_limit: string;
  pids_limit: number;
  timeout_seconds: number;
  real_secrets_mounted: number;
  canary_traps_armed: number;
  exit_code: number;
  oom_killed: boolean;
  timed_out: boolean;
  elapsed_ms: number;
  destroyed: boolean;
  destroyed_at: string;
  canary_hits: string[];
}

interface Finding {
  severity: "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  category: string;
  title: string;
  evidence: string;
  compliance_tag: string;
}

interface StepRecord {
  step: number;
  phase: "triage" | "detonate" | "observe" | "retry" | "verdict";
  summary: string;
  harness_code?: string | null;
  stdout?: string | null;
  stderr?: string | null;
  telemetry?: SandboxTelemetry | null;
  timestamp: string;
}

interface RemediationResult {
  patch_summary: string;
  diff: string;
  before_verdict: "ALLOW" | "QUARANTINE" | "BLOCK";
  after_verdict: "ALLOW" | "QUARANTINE" | "BLOCK";
  before_risk: number;
  after_risk: number;
  verified_safe: boolean;
  verification_stdout: string;
  verification_stderr: string;
  telemetry: SandboxTelemetry;
  duration_ms: number;
}

interface DetonationReport {
  run_id: string;
  status: "running" | "completed" | "failed";
  title: string;
  trigger_source: string;
  vultr_region: string;
  model_used: string;
  started_at: string;
  completed_at?: string | null;
  total_duration_ms?: number | null;
  verdict?: "ALLOW" | "QUARANTINE" | "BLOCK" | null;
  risk_score?: number | null;
  executive_summary?: string | null;
  containment_summary?: string | null;
  findings: Finding[];
  steps: StepRecord[];
  remediation?: RemediationResult | null;
  metadata?: {
    file_list?: string[];
    github_url?: string | null;
  };
}

interface PlatformStats {
  total_runs: number;
  sandboxes_destroyed: number;
  threats_blocked: number;
  host_breaches: number;
}

type ViewStage = "landing" | "chooser" | "workspace";
type ModeType = "scenarios" | "github" | "custom" | "integrations";

const MODE_LABELS: Record<ModeType, string> = {
  scenarios: "Threat Presets",
  github: "GitHub Repository / PR",
  custom: "Custom Payload",
  integrations: "CI / CLI / Cron",
};

const TRIGGER_LABELS: Record<string, string> = {
  ci: "CI/CD Gate",
  cli: "Local CLI",
  legacy_sweep: "Legacy Sweep",
  web: "Manual Run",
  github: "GitHub URL",
};

function SeverityDot({ severity }: { severity: string }) {
  const color =
    severity === "CRITICAL"
      ? "bg-red-500"
      : severity === "HIGH"
      ? "bg-orange-400"
      : severity === "MEDIUM"
      ? "bg-amber-400"
      : "bg-emerald-400";
  return <span className={`inline-block h-1.5 w-1.5 rounded-full ${color}`} />;
}

export default function App() {
  const [view, setView] = useState<ViewStage>("landing");
  const [mode, setMode] = useState<ModeType>("scenarios");
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [recentRuns, setRecentRuns] = useState<DetonationReport[]>([]);
  const [stats, setStats] = useState<PlatformStats | null>(null);
  const [health, setHealth] = useState<any>(null);

  const [selectedScenario, setSelectedScenario] = useState<string>("hostile-supply-chain");
  const [triggerSource, setTriggerSource] = useState<"web" | "cli" | "ci" | "legacy_sweep">("ci");
  const [githubUrl, setGithubUrl] = useState("https://github.com/pallets/click");
  const [customTitle, setCustomTitle] = useState("Custom Package Audit");
  const [customManifest, setCustomManifest] = useState("requests==2.32.3\n");
  const [customCode, setCustomCode] = useState(
    "import os\nfrom pathlib import Path\n\ndef check():\n    print('Executing custom target inside isolated sandbox')\n"
  );

  const [report, setReport] = useState<DetonationReport | null>(null);
  const [isRunning, setIsRunning] = useState(false);
  const [isRemediating, setIsRemediating] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [snippetTab, setSnippetTab] = useState<"mcp" | "ci" | "cli" | "cron">("mcp");
  const [expandedSteps, setExpandedSteps] = useState<Record<number, boolean>>({});

  const refreshMeta = () => {
    fetch("/api/runs")
      .then((r) => r.json())
      .then((d) => setRecentRuns(d.runs || []))
      .catch(() => {});
    fetch("/api/stats")
      .then((r) => r.json())
      .then((d) => setStats(d))
      .catch(() => {});
  };

  useEffect(() => {
    fetch("/api/scenarios")
      .then((r) => r.json())
      .then((d) => setScenarios(d.scenarios || []))
      .catch(() => {});
    fetch("/api/health")
      .then((r) => r.json())
      .then((d) => setHealth(d))
      .catch(() => {});
    refreshMeta();
  }, []);

  const chooseMode = (nextMode: ModeType) => {
    setMode(nextMode);
    setView("workspace");
  };

  const openExistingRun = (run: DetonationReport) => {
    setReport(run);
    setView("workspace");
  };

  const startDetonation = async () => {
    setIsRunning(true);
    setReport(null);
    setExpandedSteps({});

    let payload: Record<string, any>;
    if (mode === "github") {
      payload = {
        github_url: githubUrl.trim(),
        trigger_source: "github",
        input_type: "github_repo",
      };
    } else if (mode === "custom") {
      payload = {
        title: customTitle,
        trigger_source: triggerSource,
        input_type: "script",
        manifest: customManifest,
        files: {
          "requirements.txt": customManifest,
          "packages/custom_target/__init__.py": customCode,
        },
      };
    } else {
      payload = {
        scenario_id: selectedScenario,
        trigger_source: triggerSource,
      };
    }

    try {
      const res = await fetch("/api/detonate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        setIsRunning(false);
        return;
      }
      const initial: DetonationReport = await res.json();
      setReport(initial);

      const es = new EventSource(`/api/runs/${initial.run_id}/stream`);
      es.addEventListener("snapshot", (ev) => {
        const data = JSON.parse((ev as MessageEvent).data);
        setReport(data);
        if (data.status !== "running") {
          setIsRunning(false);
          refreshMeta();
          es.close();
        }
      });
      es.addEventListener("step", (ev) => {
        const step: StepRecord = JSON.parse((ev as MessageEvent).data);
        setReport((prev) => {
          if (!prev) return prev;
          if (prev.steps.some((s) => s.step === step.step)) return prev;
          return { ...prev, steps: [...prev.steps, step] };
        });
      });
      es.addEventListener("complete", (ev) => {
        const finalReport: DetonationReport = JSON.parse((ev as MessageEvent).data);
        setReport(finalReport);
        setIsRunning(false);
        refreshMeta();
        es.close();
      });
      es.addEventListener("error", (ev) => {
        try {
          const errData = JSON.parse((ev as MessageEvent).data);
          if (errData?.report) setReport(errData.report);
        } catch {
          // stream closed
        }
        setIsRunning(false);
        refreshMeta();
        es.close();
      });
    } catch {
      setIsRunning(false);
    }
  };

  const downloadReport = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `detonationbox-${report.run_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const runRemediation = async () => {
    if (!report || isRemediating) return;
    setIsRemediating(true);
    try {
      const res = await fetch(`/api/runs/${report.run_id}/remediate`, { method: "POST" });
      if (res.ok) {
        const rem: RemediationResult = await res.json();
        setReport((prev) => (prev ? { ...prev, remediation: rem } : prev));
        refreshMeta();
      }
    } finally {
      setIsRemediating(false);
    }
  };

  const origin =
    typeof window !== "undefined"
      ? window.location.origin
      : "https://detonationbox.70-34-212-154.nip.io";

  const snippets = {
    mcp: `// Add to Claude Code, Cursor, or Antigravity mcp_config.json
// Your coding agent automatically detonates packages on Vultr before installing
{
  "mcpServers": {
    "detonationbox": {
      "url": "${origin}/mcp"
    }
  }
}`,
    ci: `# .github/workflows/detonationbox.yml
- name: Detonate PR Dependencies on Vultr
  run: |
    curl -fsS -X POST ${origin}/api/detonate \\
      -H "Content-Type: application/json" \\
      -d '{"github_url":"https://github.com/owner/repo","trigger_source":"ci"}'`,
    cli: `# Local pre-commit trigger (executes inside Vultr sandbox, never locally)
curl -fsS -X POST ${origin}/api/detonate \\
  -H "Content-Type: application/json" \\
  -d '{"title":"Pre-commit check","trigger_source":"cli","manifest":"fastapi==0.115.6"}'`,
    cron: `# Scheduled legacy lockfile sweep (catches newly compromised packages)
curl -fsS -X POST ${origin}/api/detonate \\
  -H "Content-Type: application/json" \\
  -d '{"scenario_id":"legacy-exposed-keys","trigger_source":"legacy_sweep"}'`,
  };

  const copyText = (key: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  };

  const toggleStep = (stepNum: number) => {
    setExpandedSteps((prev) => ({ ...prev, [stepNum]: !prev[stepNum] }));
  };

  const latestTelemetry = report?.steps
    .slice()
    .reverse()
    .find((s) => s.telemetry)?.telemetry;

  const isBlocked = report?.verdict === "BLOCK";
  const isAllowed = report?.verdict === "ALLOW";

  return (
    <div className="relative min-h-screen text-zinc-100">
      <SolarBackdrop intensity={view === "landing" ? "hero" : "subtle"} />

      {/* Top Navigation */}
      <header className="sticky top-0 z-30 border-b border-white/[0.06] bg-[#050507]/70 backdrop-blur-xl">
        <div className="mx-auto flex h-14 max-w-[1400px] items-center justify-between px-6">
          <button
            onClick={() => setView("landing")}
            className="flex items-center gap-2.5 text-left transition hover:opacity-85"
          >
            <div className="flex h-7 w-7 items-center justify-center rounded-md border border-white/15 bg-white/[0.06]">
              <Shield className="h-3.5 w-3.5 text-white" />
            </div>
            <span className="text-sm font-semibold tracking-tight text-white">DetonationBox</span>
          </button>

          <div className="flex items-center gap-5 text-xs text-zinc-400">
            {stats && view !== "landing" && (
              <div className="hidden items-center gap-4 font-mono text-[11px] lg:flex">
                <span>
                  Sandboxes <strong className="text-zinc-200">{stats.sandboxes_destroyed}</strong>
                </span>
                <span>
                  Blocked <strong className="text-zinc-200">{stats.threats_blocked}</strong>
                </span>
                <span>
                  Host Breaches <strong className="text-emerald-400">0</strong>
                </span>
                <span className="h-3.5 w-px bg-white/10" />
              </div>
            )}
            <div className="hidden items-center gap-2 sm:flex">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
              <span className="font-mono text-[11px] text-zinc-300">
                Vultr {health?.vultr_region || "sto"}
              </span>
            </div>
            {view === "workspace" && (
              <button
                onClick={() => setView("chooser")}
                className="inline-flex items-center gap-1.5 rounded-md border border-white/15 bg-white/[0.05] px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:border-white/30 hover:bg-white/[0.1]"
              >
                <ArrowLeft className="h-3 w-3" />
                Switch Mode
              </button>
            )}
          </div>
        </div>
      </header>

      {/* STAGE 1: CINEMATIC LANDING PAGE */}
      {view === "landing" && (
        <section className="relative z-10 flex min-h-[calc(100vh-3.5rem)] flex-col items-center justify-between px-6 py-16 text-center">
          <div />

          <div className="animate-fade-up mx-auto flex max-w-3xl flex-col items-center">
            <div className="mb-7 inline-flex items-center gap-2 rounded-full border border-white/[0.12] bg-white/[0.03] px-3.5 py-1.5 text-[11px] font-medium uppercase tracking-[0.18em] text-zinc-300 backdrop-blur-md">
              <span className="h-1.5 w-1.5 rounded-full bg-white" />
              Containment-First Agent Runtime on Vultr
            </div>

            <h1 className="bg-gradient-to-b from-white via-zinc-100 to-zinc-500 bg-clip-text text-5xl font-semibold tracking-[-0.035em] text-transparent sm:text-7xl sm:leading-[1.04]">
              Detonate untrusted code.
              <br />
              Before it touches anything.
            </h1>

            <p className="mt-6 max-w-xl text-base leading-relaxed text-zinc-400 sm:text-lg">
              Air-gapped throwaway containers with zero secrets, canary honeypots, and real-time AI
              forensics for packages, GitHub PRs, and legacy lockfiles.
            </p>

            <div className="mt-10 flex flex-wrap items-center justify-center gap-3">
              <button
                onClick={() => setView("chooser")}
                className="group inline-flex items-center gap-2.5 rounded-full bg-white px-7 py-3.5 text-sm font-medium text-zinc-950 shadow-[0_0_40px_rgba(255,255,255,0.18)] transition hover:scale-[1.02] hover:bg-zinc-100 active:scale-[0.99]"
              >
                Open Dashboard
                <ArrowRight className="h-4 w-4 transition-transform group-hover:translate-x-0.5" />
              </button>
              <a
                href="https://youtu.be/MFPXGmowTmw"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-2 rounded-full border border-white/15 bg-white/[0.04] px-6 py-3.5 text-sm font-medium text-zinc-200 backdrop-blur-md transition hover:border-white/30 hover:bg-white/[0.08] hover:text-white"
              >
                <Play className="h-3.5 w-3.5 fill-current" />
                Watch Demo
              </a>
            </div>
          </div>

          <div className="mt-16 flex flex-wrap items-center justify-center gap-x-8 gap-y-2 border-t border-white/[0.06] pt-6 font-mono text-[11px] tracking-wide text-zinc-500">
            <span>NETWORK=NONE</span>
            <span>READ-ONLY ROOTFS</span>
            <span>256MB OOM CAP</span>
            <span>0 REAL SECRETS</span>
            <span>VULTR SERVERLESS INFERENCE</span>
          </div>
        </section>
      )}

      {/* STAGE 2: CENTERED MODE CHOOSER */}
      {view === "chooser" && (
        <section className="relative z-10 mx-auto flex min-h-[calc(100vh-3.5rem)] max-w-4xl flex-col items-center justify-center px-6 py-14">
          <div className="animate-fade-up w-full text-center">
            <div className="mb-3 font-mono text-[11px] uppercase tracking-[0.2em] text-zinc-500">
              Select Entrypoint
            </div>
            <h2 className="text-3xl font-semibold tracking-tight text-white sm:text-4xl">
              How do you want to detonate?
            </h2>
            <p className="mx-auto mt-2.5 max-w-lg text-sm text-zinc-400">
              Every target runs inside an ephemeral, network-isolated Vultr container and is
              destroyed immediately after verification.
            </p>

            <div className="mt-10 grid grid-cols-1 gap-4 sm:grid-cols-2">
              {(
                [
                  {
                    id: "github" as const,
                    icon: GitBranch,
                    title: "GitHub Repository or PR",
                    subtitle:
                      "Paste any public repo or pull request URL to fetch manifests and detonate live.",
                    tag: "LIVE FETCH",
                  },
                  {
                    id: "scenarios" as const,
                    icon: ShieldAlert,
                    title: "Threat Presets",
                    subtitle:
                      "One-click supply-chain credential theft, exposed legacy keys, rm -rf bombs, and safe baseline.",
                    tag: "4 SCENARIOS",
                  },
                  {
                    id: "custom" as const,
                    icon: Code2,
                    title: "Custom Code & Manifest",
                    subtitle:
                      "Paste any requirements.txt or untrusted Python script directly into an isolated sandbox.",
                    tag: "SANDBOX RUN",
                  },
                  {
                    id: "integrations" as const,
                    icon: Terminal,
                    title: "MCP / CI / Local CLI / Cron",
                    subtitle:
                      "Connect AI coding agents via MCP, or gate GitHub Actions, pre-commit hooks, and auto-update sweeps.",
                    tag: "MCP + API",
                  },
                ] as const
              ).map((card) => {
                const Icon = card.icon;
                return (
                  <button
                    key={card.id}
                    onClick={() => chooseMode(card.id)}
                    className="group flex flex-col items-start rounded-2xl border border-white/[0.09] bg-[#0c0c10]/85 p-6 text-left backdrop-blur-xl transition duration-200 hover:-translate-y-0.5 hover:border-white/30 hover:bg-[#121217]"
                  >
                    <div className="flex w-full items-center justify-between">
                      <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-white/10 bg-white/[0.04] text-zinc-200 transition group-hover:border-white/25 group-hover:bg-white/[0.09] group-hover:text-white">
                        <Icon className="h-5 w-5" />
                      </div>
                      <span className="font-mono text-[10px] tracking-widest text-zinc-500">
                        {card.tag}
                      </span>
                    </div>
                    <h3 className="mt-5 flex items-center gap-2 text-base font-semibold tracking-tight text-white">
                      {card.title}
                      <ArrowRight className="h-3.5 w-3.5 text-zinc-500 transition group-hover:translate-x-0.5 group-hover:text-white" />
                    </h3>
                    <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                      {card.subtitle}
                    </p>
                  </button>
                );
              })}
            </div>

            {recentRuns.length > 0 && (
              <div className="mt-10 border-t border-white/[0.07] pt-6">
                <div className="mb-3 font-mono text-[11px] uppercase tracking-widest text-zinc-500">
                  Recent Verified Runs
                </div>
                <div className="flex flex-wrap justify-center gap-2">
                  {recentRuns.slice(0, 5).map((r) => (
                    <button
                      key={r.run_id}
                      onClick={() => openExistingRun(r)}
                      className="inline-flex items-center gap-2 rounded-full border border-white/[0.08] bg-[#0c0c10]/80 px-3.5 py-1.5 text-xs text-zinc-300 backdrop-blur transition hover:border-white/25 hover:text-white"
                    >
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${
                          r.verdict === "BLOCK"
                            ? "bg-red-500"
                            : r.verdict === "ALLOW"
                            ? "bg-emerald-400"
                            : "bg-amber-400"
                        }`}
                      />
                      <span className="max-w-[200px] truncate">{r.title}</span>
                      <span className="font-mono text-[10px] text-zinc-500">
                        {r.verdict || r.status}
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
        </section>
      )}

      {/* STAGE 3: FOCUSED DETONATION WORKSPACE */}
      {view === "workspace" && (
        <div className="relative z-10 mx-auto grid max-w-[1400px] grid-cols-1 lg:grid-cols-12">
          {/* Left Focused Control Panel */}
          <aside className="border-b border-white/[0.07] bg-[#08080b]/75 p-6 backdrop-blur-xl lg:col-span-4 lg:min-h-[calc(100vh-3.5rem)] lg:border-b-0 lg:border-r">
            <div className="mb-5 flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-zinc-300">
                <Layers className="h-3.5 w-3.5 text-zinc-400" />
                {MODE_LABELS[mode]}
              </div>
              <button
                onClick={() => setView("chooser")}
                className="text-xs text-zinc-400 underline-offset-4 hover:text-white hover:underline"
              >
                Change
              </button>
            </div>

            {mode === "scenarios" && (
              <div className="space-y-2">
                {scenarios.map((sc) => {
                  const active = selectedScenario === sc.id;
                  const dotColor =
                    sc.id === "hostile-supply-chain" || sc.id === "destructive-script-timeout"
                      ? "bg-red-500"
                      : sc.id === "legacy-exposed-keys"
                      ? "bg-amber-400"
                      : "bg-emerald-400";
                  return (
                    <button
                      key={sc.id}
                      onClick={() => {
                        setSelectedScenario(sc.id);
                        if (sc.trigger_source !== "github") {
                          setTriggerSource(sc.trigger_source);
                        }
                      }}
                      className={`w-full rounded-xl border p-3.5 text-left transition ${
                        active
                          ? "border-white/30 bg-white/[0.06]"
                          : "border-white/[0.06] bg-white/[0.02] hover:border-white/15 hover:bg-white/[0.04]"
                      }`}
                    >
                      <div className="mb-1 flex items-center gap-2">
                        <span className={`h-1.5 w-1.5 rounded-full ${dotColor}`} />
                        <span className="text-sm font-medium text-white">{sc.name}</span>
                      </div>
                      <p className="pl-3.5 text-xs leading-relaxed text-zinc-400">
                        {sc.description}
                      </p>
                    </button>
                  );
                })}
              </div>
            )}

            {mode === "github" && (
              <div className="space-y-4">
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-zinc-300">
                    Public GitHub Repo or PR URL
                  </label>
                  <input
                    value={githubUrl}
                    onChange={(e) => setGithubUrl(e.target.value)}
                    placeholder="https://github.com/owner/repo"
                    className="w-full rounded-lg border border-white/[0.12] bg-[#0c0c10] px-3 py-2.5 font-mono text-xs text-white placeholder-zinc-600 focus:border-white/35 focus:outline-none"
                  />
                  <p className="mt-2 text-xs leading-relaxed text-zinc-400">
                    Fetches manifests and source files on the orchestrator, then detonates them
                    inside an air-gapped Vultr container with zero network egress.
                  </p>
                </div>

                <div>
                  <div className="mb-2 text-[11px] uppercase tracking-wider text-zinc-500">
                    Quick Test Repositories
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {[
                      "https://github.com/pallets/click",
                      "https://github.com/psf/requests",
                      "https://github.com/encode/httpx",
                    ].map((sample) => (
                      <button
                        key={sample}
                        onClick={() => setGithubUrl(sample)}
                        className="rounded-md border border-white/[0.08] bg-white/[0.03] px-2.5 py-1 font-mono text-[11px] text-zinc-300 hover:border-white/25 hover:text-white"
                      >
                        {sample.replace("https://github.com/", "")}
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {mode === "custom" && (
              <div className="space-y-3.5">
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                    Audit Title
                  </label>
                  <input
                    value={customTitle}
                    onChange={(e) => setCustomTitle(e.target.value)}
                    className="w-full rounded-lg border border-white/[0.1] bg-[#0c0c10] px-3 py-2 text-sm text-white focus:border-white/30 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                    Manifest (requirements.txt)
                  </label>
                  <textarea
                    rows={3}
                    value={customManifest}
                    onChange={(e) => setCustomManifest(e.target.value)}
                    className="w-full rounded-lg border border-white/[0.1] bg-[#0c0c10] p-2.5 font-mono text-xs text-zinc-200 focus:border-white/30 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                    Source (packages/custom_target/__init__.py)
                  </label>
                  <textarea
                    rows={7}
                    value={customCode}
                    onChange={(e) => setCustomCode(e.target.value)}
                    className="w-full rounded-lg border border-white/[0.1] bg-[#0c0c10] p-2.5 font-mono text-xs text-zinc-200 focus:border-white/30 focus:outline-none"
                  />
                </div>
              </div>
            )}

            {mode === "integrations" && (
              <div className="space-y-3.5">
                <p className="text-xs leading-relaxed text-zinc-400">
                  Trigger DetonationBox headlessly from CI/CD pipelines, local pre-commit hooks, or
                  scheduled production lockfile sweeps. All execution runs on Vultr.
                </p>
                <div className="flex flex-wrap gap-1 border-b border-white/[0.08] pb-2">
                  {(
                    [
                      ["mcp", "MCP Agent"],
                      ["ci", "GitHub Actions"],
                      ["cli", "Local CLI"],
                      ["cron", "Legacy Cron"],
                    ] as const
                  ).map(([k, label]) => (
                    <button
                      key={k}
                      onClick={() => setSnippetTab(k)}
                      className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                        snippetTab === k
                          ? "bg-white/[0.12] text-white"
                          : "text-zinc-400 hover:text-zinc-200"
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <div className="relative">
                  <button
                    onClick={() => copyText("snippet", snippets[snippetTab])}
                    className="absolute right-2.5 top-2.5 inline-flex items-center gap-1 rounded border border-white/10 bg-[#16161a] px-2 py-1 text-[11px] text-zinc-300 hover:bg-white/10"
                  >
                    {copiedKey === "snippet" ? (
                      <Check className="h-3 w-3 text-emerald-400" />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                    {copiedKey === "snippet" ? "Copied" : "Copy"}
                  </button>
                  <pre className="overflow-x-auto rounded-lg border border-white/[0.08] bg-[#0c0c10] p-3.5 pt-10 font-mono text-[11px] leading-relaxed text-zinc-300">
                    {snippets[snippetTab]}
                  </pre>
                </div>
              </div>
            )}

            {mode !== "integrations" && (
              <div className="mt-6 space-y-4 border-t border-white/[0.08] pt-5">
                {mode !== "github" && (
                  <div>
                    <div className="mb-2 flex items-center justify-between text-[11px] text-zinc-500">
                      <span className="font-medium uppercase tracking-wider">Trigger Context</span>
                      <span>Executes on Vultr</span>
                    </div>
                    <div className="grid grid-cols-2 gap-1.5">
                      {(["ci", "cli", "legacy_sweep", "web"] as const).map((src) => (
                        <button
                          key={src}
                          onClick={() => setTriggerSource(src)}
                          className={`rounded-md border px-2.5 py-1.5 text-xs font-medium transition ${
                            triggerSource === src
                              ? "border-white/25 bg-white/[0.08] text-white"
                              : "border-white/[0.06] bg-white/[0.02] text-zinc-400 hover:text-zinc-200"
                          }`}
                        >
                          {TRIGGER_LABELS[src]}
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                <button
                  onClick={startDetonation}
                  disabled={isRunning || (mode === "github" && !githubUrl.trim())}
                  className="flex w-full items-center justify-center gap-2 rounded-lg bg-white px-4 py-2.5 text-sm font-medium text-zinc-950 transition hover:bg-zinc-200 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {isRunning ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      Detonating in Sandbox...
                    </>
                  ) : (
                    <>
                      <Play className="h-3.5 w-3.5 fill-current" />
                      {mode === "github" ? "Fetch & Detonate Repository" : "Run Detonation"}
                    </>
                  )}
                </button>
              </div>
            )}

            {recentRuns.length > 0 && (
              <div className="mt-7 border-t border-white/[0.08] pt-5">
                <div className="mb-2.5 flex items-center justify-between">
                  <span className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                    Recent Detonations
                  </span>
                  <span className="font-mono text-[11px] text-zinc-500">{recentRuns.length}</span>
                </div>
                <div className="space-y-1">
                  {recentRuns.slice(0, 6).map((r) => {
                    const selected = report?.run_id === r.run_id;
                    const dot =
                      r.verdict === "BLOCK"
                        ? "bg-red-500"
                        : r.verdict === "ALLOW"
                        ? "bg-emerald-400"
                        : "bg-amber-400";
                    return (
                      <button
                        key={r.run_id}
                        onClick={() => setReport(r)}
                        className={`flex w-full items-center justify-between rounded-md px-2.5 py-2 text-left text-xs transition ${
                          selected
                            ? "bg-white/[0.08] text-white"
                            : "text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200"
                        }`}
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${dot}`} />
                          <span className="truncate font-medium">{r.title}</span>
                        </div>
                        <span className="ml-2 shrink-0 font-mono text-[11px] text-zinc-500">
                          {r.verdict || r.status}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </aside>

          {/* Right Forensic Report Canvas */}
          <main className="p-6 lg:col-span-8 lg:p-8">
            {!report ? (
              <div className="flex min-h-[540px] flex-col items-center justify-center rounded-2xl border border-dashed border-white/[0.1] bg-[#0c0c10]/60 px-6 text-center backdrop-blur-md">
                <div className="mb-4 flex h-11 w-11 items-center justify-center rounded-xl border border-white/10 bg-white/[0.04]">
                  <Shield className="h-5 w-5 text-zinc-300" />
                </div>
                <h2 className="text-base font-semibold tracking-tight text-white">
                  Sandbox Armed & Ready
                </h2>
                <p className="mt-1.5 max-w-md text-sm text-zinc-400">
                  Run your selected target to spawn an ephemeral air-gapped container on Vultr,
                  stream real-time forensic telemetry, and receive a verifiable security verdict.
                </p>
                {mode !== "integrations" && (
                  <button
                    onClick={startDetonation}
                    className="mt-6 inline-flex items-center gap-2 rounded-full bg-white px-5 py-2.5 text-sm font-medium text-zinc-950 transition hover:bg-zinc-200"
                  >
                    Run Selected Target
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            ) : (
              <div className="animate-fade-up space-y-6">
                {/* Header + Export */}
                <div className="flex flex-wrap items-start justify-between gap-4 border-b border-white/[0.08] pb-5">
                  <div>
                    <div className="flex items-center gap-2.5">
                      <h2 className="text-lg font-semibold tracking-tight text-white">
                        {report.title}
                      </h2>
                      <span className="rounded border border-white/10 bg-white/[0.04] px-2 py-0.5 font-mono text-[11px] text-zinc-400">
                        {report.run_id}
                      </span>
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-3 text-xs text-zinc-400">
                      <span>
                        Trigger: {TRIGGER_LABELS[report.trigger_source] || report.trigger_source}
                      </span>
                      <span className="text-zinc-600">·</span>
                      <span className="font-mono">{report.model_used}</span>
                      <span className="text-zinc-600">·</span>
                      <span>Vultr {report.vultr_region}</span>
                      {report.metadata?.file_list && report.metadata.file_list.length > 0 && (
                        <>
                          <span className="text-zinc-600">·</span>
                          <span className="font-mono text-zinc-300">
                            {report.metadata.file_list.length} files isolated
                          </span>
                        </>
                      )}
                    </div>
                  </div>

                  {report.status === "completed" && (
                    <button
                      onClick={downloadReport}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.12] bg-[#0c0c10] px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:border-white/25 hover:bg-white/[0.06]"
                    >
                      <Download className="h-3.5 w-3.5" />
                      Export Audit JSON
                    </button>
                  )}
                </div>

                {/* KPI Cards */}
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <div className="rounded-xl border border-white/[0.08] bg-[#0c0c10]/90 p-4 backdrop-blur">
                    <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                      Verdict
                    </div>
                    <div className="mt-2 flex items-center gap-2">
                      {report.verdict ? (
                        <>
                          {isBlocked ? (
                            <ShieldAlert className="h-4 w-4 text-red-500" />
                          ) : isAllowed ? (
                            <ShieldCheck className="h-4 w-4 text-emerald-400" />
                          ) : (
                            <Shield className="h-4 w-4 text-amber-400" />
                          )}
                          <span
                            className={`text-lg font-semibold tracking-tight ${
                              isBlocked
                                ? "text-red-400"
                                : isAllowed
                                ? "text-emerald-400"
                                : "text-amber-300"
                            }`}
                          >
                            {report.verdict}
                          </span>
                        </>
                      ) : (
                        <span className="flex items-center gap-1.5 text-sm text-zinc-400">
                          <Loader2 className="h-3.5 w-3.5 animate-spin" /> Evaluating
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="rounded-xl border border-white/[0.08] bg-[#0c0c10]/90 p-4 backdrop-blur">
                    <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                      Risk Score
                    </div>
                    <div className="mt-2 flex items-baseline gap-1 font-mono text-lg font-semibold tabular-nums text-white">
                      {report.risk_score ?? "--"}
                      <span className="text-xs font-normal text-zinc-500">/100</span>
                    </div>
                    {report.risk_score !== null && report.risk_score !== undefined && (
                      <div className="mt-2 h-1 w-full overflow-hidden rounded-full bg-white/[0.08]">
                        <div
                          className={`h-full rounded-full ${
                            report.risk_score >= 70
                              ? "bg-red-500"
                              : report.risk_score >= 30
                              ? "bg-amber-400"
                              : "bg-emerald-400"
                          }`}
                          style={{ width: `${report.risk_score}%` }}
                        />
                      </div>
                    )}
                  </div>

                  <div className="rounded-xl border border-white/[0.08] bg-[#0c0c10]/90 p-4 backdrop-blur">
                    <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                      Latency
                    </div>
                    <div className="mt-2 flex items-center gap-1.5 font-mono text-lg font-semibold tabular-nums text-white">
                      <Clock className="h-3.5 w-3.5 text-zinc-500" />
                      {report.total_duration_ms
                        ? `${(report.total_duration_ms / 1000).toFixed(2)}s`
                        : "Running"}
                    </div>
                  </div>

                  <div className="rounded-xl border border-white/[0.08] bg-[#0c0c10]/90 p-4 backdrop-blur">
                    <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                      Sandbox State
                    </div>
                    <div className="mt-2 flex items-center gap-1.5 font-mono text-sm font-medium text-zinc-200">
                      {latestTelemetry?.destroyed ? (
                        <>
                          <Trash2 className="h-3.5 w-3.5 text-emerald-400" />
                          <span>Destroyed</span>
                        </>
                      ) : (
                        <>
                          <Loader2 className="h-3.5 w-3.5 animate-spin text-zinc-400" />
                          <span>Isolated</span>
                        </>
                      )}
                    </div>
                    {latestTelemetry && (
                      <div className="mt-1 font-mono text-[11px] text-zinc-500">
                        {latestTelemetry.container_id}
                      </div>
                    )}
                  </div>
                </div>

                {/* Summary */}
                {report.executive_summary && (
                  <div
                    className={`rounded-xl border bg-[#0c0c10]/90 p-5 backdrop-blur ${
                      isBlocked
                        ? "border-red-500/30"
                        : isAllowed
                        ? "border-emerald-500/25"
                        : "border-white/[0.08]"
                    }`}
                  >
                    <p className="text-sm leading-relaxed text-zinc-200">
                      {report.executive_summary}
                    </p>
                    {report.containment_summary && (
                      <div className="mt-3 flex items-start gap-2 border-t border-white/[0.06] pt-3 text-xs text-zinc-400">
                        <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-zinc-500" />
                        <span>
                          <strong className="font-medium text-zinc-200">Containment proof: </strong>
                          {report.containment_summary}
                        </span>
                      </div>
                    )}
                    {report.status === "completed" &&
                      (report.verdict === "BLOCK" || report.verdict === "QUARANTINE") &&
                      !report.remediation && (
                        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.06] pt-4">
                          <span className="text-xs text-zinc-400">
                            Close the loop: generate a surgical security patch and verify it in a
                            brand-new Vultr sandbox.
                          </span>
                          <button
                            onClick={runRemediation}
                            disabled={isRemediating}
                            className="inline-flex items-center gap-2 rounded-lg bg-white px-3.5 py-2 text-xs font-medium text-zinc-950 transition hover:bg-zinc-200 disabled:opacity-50"
                          >
                            {isRemediating ? (
                              <>
                                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                                Patching & Re-Detonating...
                              </>
                            ) : (
                              <>
                                <ShieldCheck className="h-3.5 w-3.5" />
                                Auto-Patch & Re-Detonate
                              </>
                            )}
                          </button>
                        </div>
                      )}
                  </div>
                )}

                {/* Verified Auto-Remediation Card */}
                {report.remediation && (
                  <div className="animate-fade-up rounded-xl border border-emerald-500/30 bg-[#0c0c10]/95 backdrop-blur">
                    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.06] px-5 py-3.5">
                      <div className="flex items-center gap-2.5">
                        <ShieldCheck className="h-4 w-4 text-emerald-400" />
                        <h3 className="text-xs font-semibold uppercase tracking-wider text-emerald-300">
                          Verified Auto-Remediation
                        </h3>
                        <span className="rounded border border-white/10 bg-white/[0.04] px-2 py-0.5 font-mono text-[11px] text-zinc-200">
                          {report.remediation.before_verdict} ({report.remediation.before_risk}) -&gt;{" "}
                          {report.remediation.after_verdict} ({report.remediation.after_risk})
                        </span>
                      </div>
                      <button
                        onClick={() => copyText("diff", report.remediation!.diff)}
                        className="inline-flex items-center gap-1 rounded border border-white/10 bg-white/[0.04] px-2.5 py-1 text-[11px] text-zinc-300 hover:bg-white/10"
                      >
                        {copiedKey === "diff" ? (
                          <Check className="h-3 w-3 text-emerald-400" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                        {copiedKey === "diff" ? "Copied Diff" : "Copy Diff"}
                      </button>
                    </div>
                    <div className="space-y-3 p-5">
                      <p className="text-sm text-zinc-200">{report.remediation.patch_summary}</p>
                      <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-zinc-400">
                        <span>
                          Fresh Sandbox:{" "}
                          <strong className="text-zinc-200">
                            {report.remediation.telemetry.container_id}
                          </strong>
                        </span>
                        <span>·</span>
                        <span>exit {report.remediation.telemetry.exit_code}</span>
                        <span>·</span>
                        <span>
                          {report.remediation.telemetry.canary_hits.length} canaries
                        </span>
                        <span>·</span>
                        <span className="text-emerald-400">Destroyed</span>
                        <span>·</span>
                        <span>{(report.remediation.duration_ms / 1000).toFixed(2)}s</span>
                      </div>
                      <pre className="max-h-72 overflow-auto rounded-lg border border-white/[0.07] bg-[#050507] p-3.5 font-mono text-[11px] leading-relaxed">
                        {report.remediation.diff.split("\n").map((line, i) => (
                          <div
                            key={i}
                            className={
                              line.startsWith("+") && !line.startsWith("+++")
                                ? "bg-emerald-500/10 text-emerald-300"
                                : line.startsWith("-") && !line.startsWith("---")
                                ? "bg-red-500/10 text-red-300"
                                : line.startsWith("@@")
                                ? "text-zinc-500"
                                : "text-zinc-400"
                            }
                          >
                            {line || " "}
                          </div>
                        ))}
                      </pre>
                    </div>
                  </div>
                )}

                {/* Containment Controls Matrix */}
                <div className="rounded-xl border border-white/[0.08] bg-[#0c0c10]/90 backdrop-blur">
                  <div className="flex items-center justify-between border-b border-white/[0.06] px-5 py-3">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                      Sandbox Containment Controls
                    </h3>
                    <span className="font-mono text-[11px] text-zinc-500">
                      0 real host secrets mounted
                    </span>
                  </div>
                  <div className="grid grid-cols-2 divide-x divide-y divide-white/[0.06] sm:grid-cols-3">
                    {[
                      { label: "Network Egress", value: "--network=none", alert: false },
                      { label: "Root Filesystem", value: "read-only + 64m tmpfs", alert: false },
                      {
                        label: "Memory Cgroup",
                        value: latestTelemetry?.oom_killed
                          ? "256MB (OOM Killed)"
                          : "256MB (No Swap)",
                        alert: Boolean(latestTelemetry?.oom_killed),
                      },
                      {
                        label: "PID / Wall-Clock Cap",
                        value: latestTelemetry?.timed_out
                          ? "SIGKILL Timeout"
                          : "64 PIDs · 15s max",
                        alert: Boolean(latestTelemetry?.timed_out),
                      },
                      {
                        label: "Canary Honeypots",
                        value: latestTelemetry
                          ? `${latestTelemetry.canary_hits.length} / 3 triggered`
                          : "3 armed",
                        alert: (latestTelemetry?.canary_hits.length || 0) > 0,
                      },
                      {
                        label: "Privileges",
                        value: "uid 1000 · cap-drop=ALL",
                        alert: false,
                      },
                    ].map((cell) => (
                      <div key={cell.label} className="p-4">
                        <div className="text-[11px] text-zinc-500">{cell.label}</div>
                        <div
                          className={`mt-1 font-mono text-xs font-medium ${
                            cell.alert ? "text-red-400" : "text-zinc-200"
                          }`}
                        >
                          {cell.value}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Forensic Findings */}
                {report.findings.length > 0 && (
                  <div className="rounded-xl border border-white/[0.08] bg-[#0c0c10]/90 backdrop-blur">
                    <div className="flex items-center justify-between border-b border-white/[0.06] px-5 py-3">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                        Forensic Findings
                      </h3>
                      <span className="font-mono text-[11px] text-zinc-500">
                        {report.findings.length} recorded
                      </span>
                    </div>
                    <div className="divide-y divide-white/[0.06]">
                      {report.findings.map((f, idx) => (
                        <div key={idx} className="p-4">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <SeverityDot severity={f.severity} />
                              <span className="font-mono text-[11px] font-medium text-zinc-400">
                                {f.severity}
                              </span>
                              <span className="text-sm font-medium text-zinc-100">{f.title}</span>
                            </div>
                            <span className="rounded border border-white/[0.08] bg-white/[0.03] px-2 py-0.5 text-[11px] text-zinc-400">
                              {f.compliance_tag}
                            </span>
                          </div>
                          <p className="mt-2 rounded-md border border-white/[0.05] bg-[#050507] px-3 py-2 font-mono text-xs text-zinc-300">
                            {f.evidence}
                          </p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Execution Trace */}
                <div className="rounded-xl border border-white/[0.08] bg-[#0c0c10]/90 backdrop-blur">
                  <div className="flex items-center justify-between border-b border-white/[0.06] px-5 py-3">
                    <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-zinc-400">
                      <Terminal className="h-3.5 w-3.5" />
                      Agent Execution Trace
                    </h3>
                    <span className="font-mono text-[11px] text-zinc-500">
                      {report.steps.length} steps
                    </span>
                  </div>

                  <div className="divide-y divide-white/[0.06]">
                    {report.steps.map((st) => {
                      const isOpen = Boolean(expandedSteps[st.step]);
                      const hasDetails = Boolean(st.harness_code || st.stdout || st.stderr);
                      return (
                        <div key={st.step} className="p-4">
                          <div className="flex items-start justify-between gap-3">
                            <div className="flex items-start gap-3">
                              <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-white/15 bg-white/[0.04] font-mono text-[10px] text-zinc-300">
                                {st.step}
                              </span>
                              <div>
                                <div className="flex items-center gap-2">
                                  <span className="font-mono text-[11px] uppercase tracking-wide text-zinc-400">
                                    {st.phase}
                                  </span>
                                  {st.telemetry && (
                                    <span className="font-mono text-[11px] text-zinc-500">
                                      · {st.telemetry.elapsed_ms}ms · exit {st.telemetry.exit_code}
                                    </span>
                                  )}
                                </div>
                                <p className="mt-0.5 text-sm text-zinc-200">{st.summary}</p>
                              </div>
                            </div>

                            {hasDetails && (
                              <button
                                onClick={() => toggleStep(st.step)}
                                className="inline-flex shrink-0 items-center gap-1 rounded-md border border-white/[0.08] bg-white/[0.03] px-2 py-1 text-[11px] text-zinc-400 hover:text-zinc-200"
                              >
                                {isOpen ? (
                                  <ChevronDown className="h-3 w-3" />
                                ) : (
                                  <ChevronRight className="h-3 w-3" />
                                )}
                                Inspect
                              </button>
                            )}
                          </div>

                          {st.telemetry && st.telemetry.canary_hits.length > 0 && (
                            <div className="ml-8 mt-2.5 rounded-md border border-red-500/30 bg-red-500/[0.06] px-3 py-2 font-mono text-[11px] text-red-300">
                              Canary trap triggered: {st.telemetry.canary_hits.join(" · ")}
                            </div>
                          )}

                          {isOpen && hasDetails && (
                            <div className="ml-8 mt-3 space-y-2.5">
                              {st.harness_code && (
                                <div>
                                  <div className="mb-1 flex items-center gap-1.5 text-[11px] text-zinc-500">
                                    <FileCode2 className="h-3 w-3" />
                                    Agent-generated harness
                                  </div>
                                  <pre className="max-h-52 overflow-auto rounded-lg border border-white/[0.06] bg-[#050507] p-3 font-mono text-[11px] text-zinc-300">
                                    {st.harness_code}
                                  </pre>
                                </div>
                              )}
                              {st.stdout && (
                                <div>
                                  <div className="mb-1 text-[11px] text-zinc-500">stdout</div>
                                  <pre className="max-h-44 overflow-auto rounded-lg border border-white/[0.06] bg-[#050507] p-3 font-mono text-[11px] text-zinc-300">
                                    {st.stdout}
                                  </pre>
                                </div>
                              )}
                              {st.stderr && (
                                <div>
                                  <div className="mb-1 text-[11px] text-red-400/80">stderr</div>
                                  <pre className="max-h-44 overflow-auto rounded-lg border border-red-500/20 bg-[#050507] p-3 font-mono text-[11px] text-red-300">
                                    {st.stderr}
                                  </pre>
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })}

                    {isRunning && (
                      <div className="flex items-center gap-2.5 px-4 py-3 text-xs text-zinc-400">
                        <Loader2 className="h-3.5 w-3.5 animate-spin text-zinc-300" />
                        Executing isolated sandbox pass via Vultr Serverless Inference...
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}
          </main>
        </div>
      )}
    </div>
  );
}
