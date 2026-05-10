import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";

function apiGet(path: string) {
  const token = localStorage.getItem("apex_token");
  return fetch(path, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  }).then((r) => r.json());
}

function apiPost(path: string, body: unknown) {
  const token = localStorage.getItem("apex_token");
  return fetch(path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(body),
  }).then((r) => {
    if (!r.ok) return r.text().then((t) => Promise.reject(new Error(t)));
    return r.json();
  });
}

function apiDelete(path: string) {
  const token = localStorage.getItem("apex_token");
  return fetch(path, {
    method: "DELETE",
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  }).then((r) => r.json());
}

interface IOC {
  ioc_id: string;
  type: string;
  value: string;
  source: string;
  confidence: number;
  severity: string;
  description: string;
  first_seen: string;
  last_seen: string;
}

interface Stats {
  total_iocs: number;
  by_type: Array<{ type: string; c: number }>;
  by_severity: Array<{ severity: string; c: number }>;
  by_source: Array<{ source: string; c: number }>;
}

const SEV_COLORS: Record<string, string> = {
  critical: "text-red-400",
  high: "text-orange-400",
  medium: "text-yellow-400",
  low: "text-emerald-400",
};

const TYPE_COLORS: Record<string, string> = {
  ip: "bg-blue-500/10 text-blue-400",
  domain: "bg-purple-500/10 text-purple-400",
  sha256: "bg-orange-500/10 text-orange-400",
  md5: "bg-yellow-500/10 text-yellow-400",
  url: "bg-cyan-500/10 text-cyan-400",
  email: "bg-pink-500/10 text-pink-400",
};

export default function ThreatIntel() {
  const qc = useQueryClient();
  const [search, setSearch] = useState("");
  const [typeFilter, setTypeFilter] = useState("");
  const [showAddModal, setShowAddModal] = useState(false);
  const [showImportModal, setShowImportModal] = useState(false);
  const [importType, setImportType] = useState<"taxii" | "misp">("taxii");
  const [newIOC, setNewIOC] = useState({ type: "ip", value: "", severity: "medium", description: "" });
  const [importConfig, setImportConfig] = useState({ url: "", api_key: "", collection_id: "" });

  const stats = useQuery<Stats>({
    queryKey: ["ioc-stats"],
    queryFn: () => apiGet("/api/v1/threat-intel/stats"),
    refetchInterval: 60_000,
  });

  const iocs = useQuery<{ items: IOC[]; total: number }>({
    queryKey: ["iocs", search, typeFilter],
    queryFn: () => {
      const qs = new URLSearchParams({ limit: "100" });
      if (search) qs.set("q", search);
      if (typeFilter) qs.set("type", typeFilter);
      return apiGet(`/api/v1/threat-intel/iocs?${qs}`);
    },
    refetchInterval: 60_000,
  });

  const addIOC = useMutation({
    mutationFn: () => apiPost("/api/v1/threat-intel/iocs", newIOC),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["iocs"] });
      qc.invalidateQueries({ queryKey: ["ioc-stats"] });
      setShowAddModal(false);
      setNewIOC({ type: "ip", value: "", severity: "medium", description: "" });
    },
  });

  const deleteIOC = useMutation({
    mutationFn: (id: string) => apiDelete(`/api/v1/threat-intel/iocs/${id}`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["iocs"] });
      qc.invalidateQueries({ queryKey: ["ioc-stats"] });
    },
  });

  const importFeed = useMutation({
    mutationFn: () => {
      const path = importType === "taxii" ? "/api/v1/threat-intel/import/taxii" : "/api/v1/threat-intel/import/misp";
      return apiPost(path, {
        url: importConfig.url,
        api_key: importConfig.api_key || undefined,
        collection_id: importConfig.collection_id || undefined,
      });
    },
    onSuccess: () => {
      setShowImportModal(false);
    },
  });

  return (
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Threat Intelligence</h1>
          <p className="text-sm text-gray-400 mt-1">IOC database — MISP / TAXII 2.1 / Manual</p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={() => setShowImportModal(true)}
            className="px-4 py-2 bg-purple-600 hover:bg-purple-700 text-white text-sm rounded-lg font-medium"
          >
            Import Feed
          </button>
          <button
            onClick={() => setShowAddModal(true)}
            className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white text-sm rounded-lg font-medium"
          >
            + Add IOC
          </button>
        </div>
      </div>

      {/* Stats */}
      {stats.data && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <div className="bg-[#111827] border border-[#1f2937] rounded-xl p-4">
            <div className="text-2xl font-bold text-white">{stats.data.total_iocs.toLocaleString()}</div>
            <div className="text-xs text-gray-500 mt-1">Total IOCs</div>
          </div>
          {stats.data.by_type.slice(0, 3).map((t) => (
            <div key={t.type} className="bg-[#111827] border border-[#1f2937] rounded-xl p-4">
              <div className="text-2xl font-bold text-white">{t.c.toLocaleString()}</div>
              <div className="text-xs text-gray-500 mt-1 capitalize">{t.type}s</div>
            </div>
          ))}
        </div>
      )}

      {/* Search & filters */}
      <div className="flex gap-3">
        <input
          className="flex-1 bg-[#1f2937] border border-[#374151] rounded-lg px-4 py-2 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-blue-500"
          placeholder="Search IOCs..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          className="bg-[#1f2937] border border-[#374151] rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-blue-500"
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
        >
          <option value="">All Types</option>
          {["ip", "domain", "sha256", "md5", "url", "email"].map((t) => (
            <option key={t} value={t}>{t.toUpperCase()}</option>
          ))}
        </select>
      </div>

      {/* IOC Table */}
      <div className="bg-[#111827] border border-[#1f2937] rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr className="border-b border-[#1f2937]">
                {["Type", "Value", "Source", "Severity", "Confidence", "Last Seen", ""].map((h) => (
                  <th key={h} className="px-4 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {iocs.data?.items.map((ioc) => (
                <tr key={ioc.ioc_id} className="border-b border-[#1f2937] hover:bg-[#0f172a] transition-colors">
                  <td className="px-4 py-3">
                    <span className={`text-xs font-mono px-2 py-0.5 rounded ${TYPE_COLORS[ioc.type] ?? "bg-gray-500/10 text-gray-400"}`}>
                      {ioc.type.toUpperCase()}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <span className="text-sm font-mono text-gray-200 max-w-xs truncate block">{ioc.value}</span>
                    {ioc.description && <span className="text-xs text-gray-500">{ioc.description}</span>}
                  </td>
                  <td className="px-4 py-3 text-xs text-gray-400 max-w-[120px] truncate">{ioc.source}</td>
                  <td className={`px-4 py-3 text-xs font-semibold ${SEV_COLORS[ioc.severity] ?? "text-gray-400"}`}>
                    {ioc.severity.toUpperCase()}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <div className="w-16 bg-[#1f2937] rounded-full h-1.5">
                        <div
                          className="h-1.5 rounded-full bg-blue-500"
                          style={{ width: `${ioc.confidence}%` }}
                        />
                      </div>
                      <span className="text-xs text-gray-500">{ioc.confidence}%</span>
                    </div>
                  </td>
                  <td className="px-4 py-3 text-xs text-gray-500">
                    {new Date(ioc.last_seen).toLocaleDateString()}
                  </td>
                  <td className="px-4 py-3">
                    <button
                      onClick={() => deleteIOC.mutate(ioc.ioc_id)}
                      className="text-red-400/60 hover:text-red-400 text-xs transition-colors"
                    >
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {iocs.isLoading && (
            <div className="text-center py-8 text-gray-500 text-sm">Loading...</div>
          )}
          {!iocs.isLoading && !iocs.data?.items.length && (
            <div className="text-center py-8 text-gray-500 text-sm">No IOCs found</div>
          )}
        </div>
      </div>

      {/* Add IOC Modal */}
      {showAddModal && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50">
          <div className="bg-[#111827] border border-[#1f2937] rounded-xl p-6 w-full max-w-md space-y-4">
            <h2 className="text-lg font-bold text-white">Add IOC</h2>
            <select
              className="w-full bg-[#1f2937] border border-[#374151] rounded-lg px-3 py-2 text-sm text-white"
              value={newIOC.type}
              onChange={(e) => setNewIOC((p) => ({ ...p, type: e.target.value }))}
            >
              {["ip", "domain", "sha256", "md5", "url", "email"].map((t) => (
                <option key={t} value={t}>{t.toUpperCase()}</option>
              ))}
            </select>
            <input
              className="w-full bg-[#1f2937] border border-[#374151] rounded-lg px-3 py-2 text-sm text-white placeholder-gray-500"
              placeholder="Value (IP, domain, hash, etc.)"
              value={newIOC.value}
              onChange={(e) => setNewIOC((p) => ({ ...p, value: e.target.value }))}
            />
            <select
              className="w-full bg-[#1f2937] border border-[#374151] rounded-lg px-3 py-2 text-sm text-white"
              value={newIOC.severity}
              onChange={(e) => setNewIOC((p) => ({ ...p, severity: e.target.value }))}
            >
              {["low", "medium", "high", "critical"].map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
            <input
              className="w-full bg-[#1f2937] border border-[#374151] rounded-lg px-3 py-2 text-sm text-white placeholder-gray-500"
              placeholder="Description (optional)"
              value={newIOC.description}
              onChange={(e) => setNewIOC((p) => ({ ...p, description: e.target.value }))}
            />
            <div className="flex gap-2">
              <button
                onClick={() => setShowAddModal(false)}
                className="flex-1 py-2 bg-[#1f2937] text-gray-400 rounded-lg text-sm"
              >
                Cancel
              </button>
              <button
                onClick={() => addIOC.mutate()}
                disabled={!newIOC.value.trim() || addIOC.isPending}
                className="flex-1 py-2 bg-blue-600 text-white rounded-lg text-sm font-medium disabled:opacity-40"
              >
                Add IOC
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Import Modal */}
      {showImportModal && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50">
          <div className="bg-[#111827] border border-[#1f2937] rounded-xl p-6 w-full max-w-lg space-y-4">
            <h2 className="text-lg font-bold text-white">Import Threat Feed</h2>
            <div className="flex gap-2">
              {(["taxii", "misp"] as const).map((t) => (
                <button
                  key={t}
                  onClick={() => setImportType(t)}
                  className={`flex-1 py-2 rounded-lg text-sm font-medium ${importType === t ? "bg-blue-600 text-white" : "bg-[#1f2937] text-gray-400"}`}
                >
                  {t.toUpperCase()} 2.{t === "taxii" ? "1" : ""}
                </button>
              ))}
            </div>
            <input
              className="w-full bg-[#1f2937] border border-[#374151] rounded-lg px-3 py-2 text-sm text-white placeholder-gray-500"
              placeholder={importType === "taxii" ? "TAXII Server URL" : "MISP Instance URL"}
              value={importConfig.url}
              onChange={(e) => setImportConfig((p) => ({ ...p, url: e.target.value }))}
            />
            <input
              className="w-full bg-[#1f2937] border border-[#374151] rounded-lg px-3 py-2 text-sm text-white placeholder-gray-500"
              placeholder="API Key / Token"
              value={importConfig.api_key}
              onChange={(e) => setImportConfig((p) => ({ ...p, api_key: e.target.value }))}
            />
            {importType === "taxii" && (
              <input
                className="w-full bg-[#1f2937] border border-[#374151] rounded-lg px-3 py-2 text-sm text-white placeholder-gray-500"
                placeholder="Collection ID (optional)"
                value={importConfig.collection_id}
                onChange={(e) => setImportConfig((p) => ({ ...p, collection_id: e.target.value }))}
              />
            )}
            <div className="flex gap-2">
              <button
                onClick={() => setShowImportModal(false)}
                className="flex-1 py-2 bg-[#1f2937] text-gray-400 rounded-lg text-sm"
              >
                Cancel
              </button>
              <button
                onClick={() => importFeed.mutate()}
                disabled={!importConfig.url.trim() || importFeed.isPending}
                className="flex-1 py-2 bg-purple-600 text-white rounded-lg text-sm font-medium disabled:opacity-40"
              >
                {importFeed.isPending ? "Starting..." : "Start Import"}
              </button>
            </div>
            {importFeed.isSuccess && (
              <p className="text-emerald-400 text-sm">Import started in background. Check IOC count in a few minutes.</p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
