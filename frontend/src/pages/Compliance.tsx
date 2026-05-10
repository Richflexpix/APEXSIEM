import { useState } from "react";
import { useQuery } from "@tanstack/react-query";

interface ComplianceSummary {
  total: number;
  pass: number;
  warn: number;
  fail: number;
  error: number;
  compliance_pct: number;
}

interface ControlResult {
  control_id: string;
  title: string;
  description: string;
  status: "pass" | "warn" | "fail" | "error" | "unknown";
  evidence: string;
  details: Record<string, unknown>;
}

interface FrameworkReport {
  framework: string;
  generated_at: string;
  evaluation_period_hours: number;
  summary: ComplianceSummary;
  controls: ControlResult[];
}

interface OverviewResponse {
  generated_at: string;
  evaluation_period_hours: number;
  frameworks: {
    pci_dss: { name: string; summary: ComplianceSummary };
    hipaa: { name: string; summary: ComplianceSummary };
    soc2: { name: string; summary: ComplianceSummary };
  };
}

const FW_KEYS = [
  { key: "pci-dss", label: "PCI-DSS v4.0", apiKey: "pci_dss" },
  { key: "hipaa", label: "HIPAA", apiKey: "hipaa" },
  { key: "soc2", label: "SOC 2 Type II", apiKey: "soc2" },
] as const;

const STATUS_STYLES: Record<string, { bg: string; text: string; label: string }> = {
  pass: { bg: "bg-emerald-500/10", text: "text-emerald-400", label: "PASS" },
  warn: { bg: "bg-yellow-500/10", text: "text-yellow-400", label: "WARN" },
  fail: { bg: "bg-red-500/10", text: "text-red-400", label: "FAIL" },
  error: { bg: "bg-gray-500/10", text: "text-gray-400", label: "ERR" },
  unknown: { bg: "bg-gray-500/10", text: "text-gray-400", label: "?" },
};

function apiGet(path: string) {
  const token = localStorage.getItem("apex_token");
  return fetch(path, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  }).then((r) => r.json());
}

function CircleProgress({ pct, size = 80 }: { pct: number; size?: number }) {
  const r = (size - 8) / 2;
  const circ = 2 * Math.PI * r;
  const dash = (pct / 100) * circ;
  const color = pct >= 80 ? "#22c55e" : pct >= 60 ? "#eab308" : "#ef4444";
  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="#1f2937" strokeWidth={6} />
      <circle
        cx={size / 2}
        cy={size / 2}
        r={r}
        fill="none"
        stroke={color}
        strokeWidth={6}
        strokeDasharray={`${dash} ${circ - dash}`}
        strokeLinecap="round"
        transform={`rotate(-90 ${size / 2} ${size / 2})`}
      />
      <text x="50%" y="50%" dominantBaseline="middle" textAnchor="middle" fill={color} fontSize="14" fontWeight="700">
        {pct}%
      </text>
    </svg>
  );
}

function SummaryCard({ fw, summary }: { fw: string; summary: ComplianceSummary }) {
  return (
    <div className="bg-[#111827] border border-[#1f2937] rounded-xl p-5 flex flex-col gap-3">
      <div className="flex items-center justify-between">
        <span className="text-sm font-semibold text-gray-300">{fw}</span>
        <CircleProgress pct={summary.compliance_pct} size={64} />
      </div>
      <div className="grid grid-cols-4 gap-2 text-center">
        {[
          { label: "Pass", val: summary.pass, color: "text-emerald-400" },
          { label: "Warn", val: summary.warn, color: "text-yellow-400" },
          { label: "Fail", val: summary.fail, color: "text-red-400" },
          { label: "Total", val: summary.total, color: "text-gray-300" },
        ].map(({ label, val, color }) => (
          <div key={label}>
            <div className={`text-xl font-bold ${color}`}>{val}</div>
            <div className="text-[10px] text-gray-500">{label}</div>
          </div>
        ))}
      </div>
    </div>
  );
}

function ControlRow({ ctrl }: { ctrl: ControlResult }) {
  const [open, setOpen] = useState(false);
  const st = STATUS_STYLES[ctrl.status] ?? STATUS_STYLES.unknown;
  return (
    <div
      className="bg-[#111827] border border-[#1f2937] rounded-lg overflow-hidden cursor-pointer hover:border-blue-800/60 transition-colors"
      onClick={() => setOpen((o) => !o)}
    >
      <div className="flex items-center gap-3 p-4">
        <span className={`text-xs font-bold px-2 py-0.5 rounded ${st.bg} ${st.text}`}>
          {st.label}
        </span>
        <div className="flex-1 min-w-0">
          <span className="text-xs text-blue-400 font-mono mr-2">{ctrl.control_id}</span>
          <span className="text-sm text-gray-200">{ctrl.title}</span>
        </div>
        <span className="text-gray-600 text-xs">{open ? "▲" : "▼"}</span>
      </div>
      {open && (
        <div className="px-4 pb-4 border-t border-[#1f2937] pt-3 space-y-2">
          <p className="text-xs text-gray-400">{ctrl.description}</p>
          <div className="bg-[#0a0e1a] rounded-lg p-3 text-xs text-gray-300">
            <span className="text-gray-500">Evidence: </span>{ctrl.evidence}
          </div>
        </div>
      )}
    </div>
  );
}

export default function Compliance() {
  const [activeFramework, setActiveFramework] = useState<typeof FW_KEYS[number]["key"]>("pci-dss");
  const hours = 720;

  const overview = useQuery<OverviewResponse>({
    queryKey: ["compliance-overview"],
    queryFn: () => apiGet(`/api/v1/compliance/overview?hours=${hours}`),
    refetchInterval: 300_000,
  });

  const detail = useQuery<FrameworkReport>({
    queryKey: ["compliance-detail", activeFramework],
    queryFn: () => apiGet(`/api/v1/compliance/${activeFramework}?hours=${hours}`),
    refetchInterval: 300_000,
  });

  function handleExport() {
    const token = localStorage.getItem("apex_token");
    const url = `/api/v1/compliance/export/${activeFramework}?hours=${hours}`;
    fetch(url, { headers: token ? { Authorization: `Bearer ${token}` } : {} })
      .then((r) => r.text())
      .then((text) => {
        const blob = new Blob([text], { type: "text/plain" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = `apex-compliance-${activeFramework}-${new Date().toISOString().slice(0, 10)}.txt`;
        a.click();
      });
  }

  return (
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Compliance Reporting</h1>
          <p className="text-sm text-gray-400 mt-1">
            Automated control evidence — last 30 days
          </p>
        </div>
        <button
          onClick={handleExport}
          className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white text-sm rounded-lg font-medium transition-colors"
        >
          Export Report
        </button>
      </div>

      {/* Framework summary cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {FW_KEYS.map((fw) => {
          const summary = overview.data?.frameworks[fw.apiKey]?.summary;
          return summary ? (
            <SummaryCard key={fw.key} fw={fw.label} summary={summary} />
          ) : (
            <div key={fw.key} className="bg-[#111827] border border-[#1f2937] rounded-xl p-5 animate-pulse h-40" />
          );
        })}
      </div>

      {/* Framework selector */}
      <div className="flex gap-2">
        {FW_KEYS.map((fw) => (
          <button
            key={fw.key}
            onClick={() => setActiveFramework(fw.key)}
            className={`px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
              activeFramework === fw.key
                ? "bg-blue-600 text-white"
                : "bg-[#1f2937] text-gray-400 hover:text-white"
            }`}
          >
            {fw.label}
          </button>
        ))}
      </div>

      {/* Control details */}
      <div className="space-y-2">
        {detail.isLoading &&
          Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="h-14 bg-[#111827] rounded-lg animate-pulse" />
          ))}
        {detail.data?.controls.map((ctrl) => (
          <ControlRow key={ctrl.control_id} ctrl={ctrl} />
        ))}
      </div>
    </div>
  );
}
