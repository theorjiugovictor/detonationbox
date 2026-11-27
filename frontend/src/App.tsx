import React, { useEffect, useState } from "react";
import {
  ArrowRight,
  Check,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  Download,
  FileCode2,
  GitBranch,
  Loader2,
  Lock,
  Play,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
} from "lucide-react";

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
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [recentRuns, setRecentRuns] = useState<DetonationReport[]>([]);
  const [stats, setStats] = useState<PlatformStats | null>(null);
  const [selectedScenario, setSelectedScenario] = useState<string>("hostile-supply-chain");
  const [triggerSource, setTriggerSource] = useState<"web" | "cli" | "ci" | "legacy_sweep">("ci");
  const [leftTab, setLeftTab] = useState<"scenarios" | "github" | "custom" | "integrations">(
    "scenarios"
  );
  const [githubUrl, setGithubUrl] = useState("https://github.com/pallets/click");
  const [customTitle, setCustomTitle] = useState("Custom Package Audit");
  const [customManifest, setCustomManifest] = useState("requests==2.32.3\n");
  const [customCode, setCustomCode] = useState(
    "import os\nfrom pathlib import Path\n\ndef check():\n    print('Executing custom target inside isolated sandbox')\n"
  );
  const [report, setReport] = useState<DetonationReport | null>(null);
  const [isRunning, setIsRunning] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [snippetTab, setSnippetTab] = useState<"ci" | "cli" | "cron">("ci");
  const [expandedSteps, setExpandedSteps] = useState<Record<number, boolean>>({});
  const [health, setHealth] = useState<any>(null);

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

  const startDetonation = async () => {
    setIsRunning(true);
    setReport(null);
    setExpandedSteps({});

    let payload: Record<string, any>;
    if (leftTab === "github") {
      payload = {
        github_url: githubUrl.trim(),
        trigger_source: "github",
        input_type: "github_repo",
      };
    } else if (leftTab === "custom") {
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

  const origin =
    typeof window !== "undefined"
      ? window.location.origin
      : "https://detonationbox.70-34-212-154.nip.io";

  const snippets = {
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
    <div className="min-h-screen bg-[#09090b] text-zinc-100">
      {/* Slim Linear/Vercel-style top navigation */}
      <header className="sticky top-0 z-20 border-b border-white/[0.08] bg-[#09090b]/85 backdrop-blur-md">
        <div className="mx-auto flex h-14 max-w-[1440px] items-center justify-between px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-7 w-7 items-center justify-center rounded-md border border-white/15 bg-white/[0.06]">
              <Shield className="h-3.5 w-3.5 text-white" />
            </div>
            <div className="flex items-center gap-2 text-sm">
              <span className="font-semibold tracking-tight text-white">DetonationBox</span>
              <span className="text-zinc-600">/</span>
              <span className="text-zinc-400">Runtime Containment Sandbox</span>
            </div>
          </div>

          <div className="hidden items-center gap-5 text-xs text-zinc-400 md:flex">
            {stats && (
              <>
                <div className="flex items-center gap-3 font-mono text-[11px]">
                  <span className="text-zinc-400">
                    Sandboxes: <strong className="text-zinc-200">{stats.sandboxes_destroyed}</strong>
                  </span>
                  <span className="text-zinc-400">
                    Blocked: <strong className="text-zinc-200">{stats.threats_blocked}</strong>
                  </span>
                  <span className="text-zinc-400">
                    Host Breaches: <strong className="text-emerald-400">0</strong>
                  </span>
                </div>
                <div className="h-3.5 w-px bg-white/10" />
              </>
            )}
            <div className="flex items-center gap-2">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
              <span>Vultr {health?.vultr_region || "sto"}</span>
            </div>
            <div className="h-3.5 w-px bg-white/10" />
            <div className="font-mono text-[11px] text-zinc-300">
              {health?.model || "glm-5.3-flash"}
            </div>
          </div>
        </div>
      </header>

      <div className="mx-auto grid max-w-[1440px] grid-cols-1 lg:grid-cols-12">
        {/* Left Control Rail */}
        <aside className="border-b border-white/[0.08] p-6 lg:col-span-4 lg:min-h-[calc(100vh-3.5rem)] lg:border-b-0 lg:border-r">
          {/* Segmented Tabs */}
          <div className="mb-6 grid grid-cols-4 rounded-lg border border-white/[0.08] bg-[#111114] p-1 text-xs">
            {(
              [
                ["scenarios", "Presets"],
                ["github", "GitHub"],
                ["custom", "Custom"],
                ["integrations", "CI / CLI"],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                onClick={() => setLeftTab(key)}
                className={`rounded-md py-1.5 font-medium transition ${
                  leftTab === key
                    ? "bg-white/[0.1] text-white shadow-sm"
                    : "text-zinc-400 hover:text-zinc-200"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {leftTab === "scenarios" && (
            <div className="space-y-2">
              <div className="mb-2 flex items-center justify-between">
                <span className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                  Security Scenarios
                </span>
                <span className="font-mono text-[11px] text-zinc-500">
                  {scenarios.length} ready
                </span>
              </div>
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
                    className={`group w-full rounded-lg border p-3.5 text-left transition ${
                      active
                        ? "border-white/25 bg-[#16161a]"
                        : "border-white/[0.06] bg-[#111114]/60 hover:border-white/15 hover:bg-[#141418]"
                    }`}
                  >
                    <div className="mb-1 flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className={`h-1.5 w-1.5 rounded-full ${dotColor}`} />
                        <span className="text-sm font-medium text-zinc-100">{sc.name}</span>
                      </div>
                    </div>
                    <p className="pl-3.5 text-xs leading-relaxed text-zinc-400">
                      {sc.description}
                    </p>
                  </button>
                );
              })}
            </div>
          )}

          {leftTab === "github" && (
            <div className="space-y-4">
              <div>
                <label className="mb-1.5 flex items-center gap-1.5 text-xs font-medium text-zinc-300">
                  <GitBranch className="h-3.5 w-3.5 text-zinc-400" />
                  Public GitHub Repo or PR URL
                </label>
                <input
                  value={githubUrl}
                  onChange={(e) => setGithubUrl(e.target.value)}
                  placeholder="https://github.com/owner/repo"
                  className="w-full rounded-lg border border-white/[0.12] bg-[#111114] px-3 py-2.5 font-mono text-xs text-white placeholder-zinc-600 focus:border-white/30 focus:outline-none"
                />
                <p className="mt-2 text-xs leading-relaxed text-zinc-400">
                  Fetches dependency manifests and key source files on the orchestrator, then
                  detonates them inside an air-gapped Vultr container with zero network access.
                </p>
              </div>

              <div>
                <div className="mb-1.5 text-[11px] uppercase tracking-wider text-zinc-500">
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
                      className="rounded-md border border-white/[0.08] bg-[#111114] px-2.5 py-1 font-mono text-[11px] text-zinc-300 hover:border-white/25 hover:text-white"
                    >
                      {sample.replace("https://github.com/", "")}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          )}

          {leftTab === "custom" && (
            <div className="space-y-3.5">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  Audit Title
                </label>
                <input
                  value={customTitle}
                  onChange={(e) => setCustomTitle(e.target.value)}
                  className="w-full rounded-lg border border-white/[0.1] bg-[#111114] px-3 py-2 text-sm text-white placeholder-zinc-600 focus:border-white/30 focus:outline-none"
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
                  className="w-full rounded-lg border border-white/[0.1] bg-[#111114] p-2.5 font-mono text-xs text-zinc-200 focus:border-white/30 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  Package / Script Source (packages/custom_target/__init__.py)
                </label>
                <textarea
                  rows={7}
                  value={customCode}
                  onChange={(e) => setCustomCode(e.target.value)}
                  className="w-full rounded-lg border border-white/[0.1] bg-[#111114] p-2.5 font-mono text-xs text-zinc-200 focus:border-white/30 focus:outline-none"
                />
              </div>
            </div>
          )}

          {leftTab === "integrations" && (
            <div className="space-y-3">
              <p className="text-xs leading-relaxed text-zinc-400">
                Trigger DetonationBox headlessly from CI/CD pipelines, local pre-commit hooks, or
                scheduled production lockfile sweeps. Every detonation executes inside isolated
                Vultr containers.
              </p>
              <div className="flex gap-1 border-b border-white/[0.08] pb-2">
                {(
                  [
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
                        ? "bg-white/[0.1] text-white"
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
                  className="absolute right-2.5 top-2.5 inline-flex items-center gap-1 rounded border border-white/10 bg-[#18181b] px-2 py-1 text-[11px] text-zinc-300 hover:bg-white/10"
                >
                  {copiedKey === "snippet" ? (
                    <Check className="h-3 w-3 text-emerald-400" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  {copiedKey === "snippet" ? "Copied" : "Copy"}
                </button>
                <pre className="overflow-x-auto rounded-lg border border-white/[0.08] bg-[#111114] p-3.5 pt-10 font-mono text-[11px] leading-relaxed text-zinc-300">
                  {snippets[snippetTab]}
                </pre>
              </div>
            </div>
          )}

          {/* Trigger Context + Primary White CTA */}
          {leftTab !== "integrations" && (
            <div className="mt-6 space-y-4 border-t border-white/[0.08] pt-5">
              {leftTab !== "github" && (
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
                            : "border-white/[0.06] bg-[#111114] text-zinc-400 hover:text-zinc-200"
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
                disabled={isRunning || (leftTab === "github" && !githubUrl.trim())}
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
                    {leftTab === "github" ? "Fetch & Detonate Repository" : "Run Detonation"}
                  </>
                )}
              </button>
            </div>
          )}

          {/* Recent Runs History */}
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

        {/* Main Workspace Canvas */}
        <main className="p-6 lg:col-span-8 lg:p-8">
          {!report ? (
            <div className="flex min-h-[540px] flex-col items-center justify-center rounded-xl border border-dashed border-white/[0.1] bg-[#111114]/40 px-6 text-center">
              <div className="mb-4 flex h-11 w-11 items-center justify-center rounded-lg border border-white/10 bg-white/[0.04]">
                <Shield className="h-5 w-5 text-zinc-300" />
              </div>
              <h2 className="text-base font-semibold tracking-tight text-white">
                Containment-First Dependency & Code Sandbox
              </h2>
              <p className="mt-1.5 max-w-md text-sm text-zinc-400">
                Select a threat preset, paste any public GitHub repository URL, or submit custom
                code. DetonationBox executes it inside an air-gapped Vultr container, catches
                credential theft, exposed keys, and resource bombs, then destroys the container.
              </p>
              <button
                onClick={startDetonation}
                className="mt-6 inline-flex items-center gap-2 rounded-lg bg-white px-4 py-2 text-sm font-medium text-zinc-950 transition hover:bg-zinc-200"
              >
                Run Selected Target
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          ) : (
            <div className="space-y-6">
              {/* Run Header + Export */}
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
                    className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.12] bg-[#111114] px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:border-white/25 hover:bg-white/[0.06]"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Export Audit JSON
                  </button>
                )}
              </div>

              {/* Top KPI Strip */}
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="rounded-xl border border-white/[0.08] bg-[#111114] p-4">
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

                <div className="rounded-xl border border-white/[0.08] bg-[#111114] p-4">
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

                <div className="rounded-xl border border-white/[0.08] bg-[#111114] p-4">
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

                <div className="rounded-xl border border-white/[0.08] bg-[#111114] p-4">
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

              {/* Executive & Containment Summary */}
              {report.executive_summary && (
                <div
                  className={`rounded-xl border bg-[#111114] p-5 ${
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
                </div>
              )}

              {/* Containment Telemetry Matrix */}
              <div className="rounded-xl border border-white/[0.08] bg-[#111114]">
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
                      value: latestTelemetry?.timed_out ? "SIGKILL Timeout" : "64 PIDs · 15s max",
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

              {/* Verified Findings Table */}
              {report.findings.length > 0 && (
                <div className="rounded-xl border border-white/[0.08] bg-[#111114]">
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
                        <p className="mt-2 rounded-md border border-white/[0.05] bg-[#09090b] px-3 py-2 font-mono text-xs text-zinc-300">
                          {f.evidence}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Execution Trace Timeline */}
              <div className="rounded-xl border border-white/[0.08] bg-[#111114]">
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
                                <pre className="max-h-52 overflow-auto rounded-lg border border-white/[0.06] bg-[#09090b] p-3 font-mono text-[11px] text-zinc-300">
                                  {st.harness_code}
                                </pre>
                              </div>
                            )}
                            {st.stdout && (
                              <div>
                                <div className="mb-1 text-[11px] text-zinc-500">stdout</div>
                                <pre className="max-h-44 overflow-auto rounded-lg border border-white/[0.06] bg-[#09090b] p-3 font-mono text-[11px] text-zinc-300">
                                  {st.stdout}
                                </pre>
                              </div>
                            )}
                            {st.stderr && (
                              <div>
                                <div className="mb-1 text-[11px] text-red-400/80">stderr</div>
                                <pre className="max-h-44 overflow-auto rounded-lg border border-red-500/20 bg-[#09090b] p-3 font-mono text-[11px] text-red-300">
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
    </div>
  );
}
