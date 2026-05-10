import { useState, useRef, useEffect } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";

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

function apiGet(path: string) {
  const token = localStorage.getItem("apex_token");
  return fetch(path, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  }).then((r) => r.json());
}

interface Message {
  role: "user" | "assistant" | "system";
  content: string;
  ts: string;
}

interface LLMStatus {
  available: boolean;
  configured_model?: string;
  available_models?: string[];
  reason?: string;
}

function MarkdownText({ text }: { text: string }) {
  const formatted = text
    .replace(/^## (.+)$/gm, '<span class="text-blue-400 font-semibold text-sm block mt-3 mb-1">$1</span>')
    .replace(/^### (.+)$/gm, '<span class="text-gray-300 font-semibold text-sm block mt-2 mb-1">$1</span>')
    .replace(/\*\*(.+?)\*\*/g, '<strong class="text-white">$1</strong>')
    .replace(/`(.+?)`/g, '<code class="bg-gray-800 text-blue-300 px-1 rounded text-xs font-mono">$1</code>')
    .replace(/^- (.+)$/gm, '<span class="block pl-4 text-gray-300">• $1</span>')
    .replace(/\n/g, "<br/>");
  return (
    <div
      className="text-sm leading-relaxed"
      dangerouslySetInnerHTML={{ __html: formatted }}
    />
  );
}

export default function LLMAssistant() {
  const [mode, setMode] = useState<"chat" | "query-gen" | "summarize">("chat");
  const [alertId, setAlertId] = useState("");
  const [question, setQuestion] = useState("");
  const [nlQuery, setNlQuery] = useState("");
  const [messages, setMessages] = useState<Message[]>([
    {
      role: "system",
      content: "APEX AI — Local LLM triage assistant. All inference runs on-premise via Ollama. No data leaves your network.",
      ts: new Date().toISOString(),
    },
  ]);
  const bottomRef = useRef<HTMLDivElement>(null);

  const status = useQuery<LLMStatus>({
    queryKey: ["llm-status"],
    queryFn: () => apiGet("/api/v1/llm/status"),
    refetchInterval: 30_000,
  });

  const triage = useMutation({
    mutationFn: (vars: { alert_id: string; question?: string }) =>
      apiPost("/api/v1/llm/triage", vars),
    onSuccess: (data) => {
      addMessage("assistant", data.answer);
    },
    onError: (e: Error) => {
      addMessage("assistant", `Error: ${e.message}`);
    },
  });

  const queryGen = useMutation({
    mutationFn: (vars: { natural_language: string }) =>
      apiPost("/api/v1/llm/query-gen", vars),
    onSuccess: (data) => {
      addMessage("assistant", data.answer);
    },
    onError: (e: Error) => {
      addMessage("assistant", `Error: ${e.message}`);
    },
  });

  function addMessage(role: "user" | "assistant", content: string) {
    setMessages((prev) => [
      ...prev,
      { role, content, ts: new Date().toISOString() },
    ]);
  }

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages]);

  function handleTriage() {
    if (!alertId.trim()) return;
    const q = question.trim() || undefined;
    addMessage("user", `Analyze alert ${alertId}${q ? `: ${q}` : ""}`);
    triage.mutate({ alert_id: alertId.trim(), question: q });
    setQuestion("");
  }

  function handleQueryGen() {
    if (!nlQuery.trim()) return;
    addMessage("user", nlQuery.trim());
    queryGen.mutate({ natural_language: nlQuery.trim() });
    setNlQuery("");
  }

  const isLoading = triage.isPending || queryGen.isPending;
  const available = status.data?.available;

  return (
    <div className="flex flex-col h-[calc(100vh-64px)] p-6 gap-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">AI Assistant</h1>
          <p className="text-sm text-gray-400 mt-1">
            Local LLM via Ollama — all data stays on-premise
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div className={`w-2 h-2 rounded-full ${available ? "bg-emerald-400" : "bg-red-500"}`} />
          <span className="text-sm text-gray-400">
            {available
              ? `${status.data?.configured_model} ready`
              : status.data?.reason ?? "Connecting..."}
          </span>
        </div>
      </div>

      {/* Mode selector */}
      <div className="flex gap-2">
        {(["chat", "query-gen", "summarize"] as const).map((m) => (
          <button
            key={m}
            onClick={() => setMode(m)}
            className={`px-3 py-1.5 rounded-lg text-sm font-medium transition-colors ${
              mode === m ? "bg-blue-600 text-white" : "bg-[#1f2937] text-gray-400 hover:text-white"
            }`}
          >
            {m === "chat" ? "Alert Triage" : m === "query-gen" ? "Query Builder" : "Summarize"}
          </button>
        ))}
      </div>

      {/* Message thread */}
      <div className="flex-1 overflow-y-auto space-y-4 min-h-0">
        {messages.map((msg, i) => (
          <div
            key={i}
            className={`flex ${msg.role === "user" ? "justify-end" : "justify-start"}`}
          >
            <div
              className={`max-w-[80%] rounded-2xl px-4 py-3 ${
                msg.role === "user"
                  ? "bg-blue-600 text-white"
                  : msg.role === "system"
                  ? "bg-[#0f172a] border border-blue-900/40 text-gray-400 text-xs"
                  : "bg-[#111827] border border-[#1f2937] text-gray-200"
              }`}
            >
              {msg.role === "assistant" ? (
                <MarkdownText text={msg.content} />
              ) : (
                <p className={`text-sm ${msg.role === "system" ? "text-xs" : ""}`}>
                  {msg.content}
                </p>
              )}
            </div>
          </div>
        ))}
        {isLoading && (
          <div className="flex justify-start">
            <div className="bg-[#111827] border border-[#1f2937] rounded-2xl px-4 py-3">
              <div className="flex gap-1">
                {[0, 1, 2].map((i) => (
                  <div
                    key={i}
                    className="w-2 h-2 bg-blue-500 rounded-full animate-bounce"
                    style={{ animationDelay: `${i * 0.15}s` }}
                  />
                ))}
              </div>
            </div>
          </div>
        )}
        <div ref={bottomRef} />
      </div>

      {/* Input area */}
      <div className="bg-[#111827] border border-[#1f2937] rounded-xl p-4 space-y-3">
        {mode === "chat" && (
          <>
            <div className="flex gap-2">
              <input
                className="flex-1 bg-[#1f2937] border border-[#374151] rounded-lg px-3 py-2 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-blue-500"
                placeholder="Alert ID (e.g. abc-123-def)"
                value={alertId}
                onChange={(e) => setAlertId(e.target.value)}
              />
            </div>
            <div className="flex gap-2">
              <input
                className="flex-1 bg-[#1f2937] border border-[#374151] rounded-lg px-3 py-2 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-blue-500"
                placeholder="Question (optional — leave blank for full triage)"
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && handleTriage()}
              />
              <button
                onClick={handleTriage}
                disabled={!alertId.trim() || isLoading || !available}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-700 disabled:opacity-40 text-white text-sm rounded-lg font-medium transition-colors"
              >
                Analyze
              </button>
            </div>
          </>
        )}

        {mode === "query-gen" && (
          <div className="flex gap-2">
            <input
              className="flex-1 bg-[#1f2937] border border-[#374151] rounded-lg px-3 py-2 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-blue-500"
              placeholder="e.g. Show failed logins from external IPs in the last 6 hours"
              value={nlQuery}
              onChange={(e) => setNlQuery(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && handleQueryGen()}
            />
            <button
              onClick={handleQueryGen}
              disabled={!nlQuery.trim() || isLoading || !available}
              className="px-4 py-2 bg-blue-600 hover:bg-blue-700 disabled:opacity-40 text-white text-sm rounded-lg font-medium transition-colors"
            >
              Generate
            </button>
          </div>
        )}

        {mode === "summarize" && (
          <p className="text-sm text-gray-400">
            Select events on the Events page and use the "Summarize with AI" button to generate a narrative summary.
          </p>
        )}

        {!available && (
          <p className="text-xs text-yellow-400">
            Ollama not connected. Set OLLAMA_URL in .env and ensure Ollama is running with{" "}
            <code className="bg-gray-800 px-1 rounded font-mono">ollama pull {status.data?.configured_model ?? "llama3.2"}</code>
          </p>
        )}
      </div>
    </div>
  );
}
