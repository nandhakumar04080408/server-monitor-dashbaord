// AI models the dashboard can ask: a local model behind the user's reverse proxy (Ollama, or any OpenAI-compatible
// server such as vLLM / llama.cpp / LM Studio) and Claude. Which one is used is chosen on the AI insights page and can be
// switched at any time; the scheduled reports use their own choice (the local model by default).
//
// .env (the local model's address and token stay in .env only):
//   AI_LOCAL_URL        base URL of the local model server, e.g. https://llm.example.com  (Ollama: without /api; OpenAI-compatible: with or without /v1;
//                       generate: the full URL of the one endpoint, used as it is, e.g. https://proxy.example.com/agent-api)
//   AI_LOCAL_API        ollama (default) | openai | generate (a proxy with one endpoint taking Ollama's /api/generate body:
//                       {"model", "prompt", "stream": false} → {"response": "…"})
//   AI_LOCAL_MODEL      default model name, e.g. qwen3-vl:8b (can be changed on the page)
//   AI_LOCAL_TOKEN      optional: sent as "Authorization: Bearer …" (for a proxy that asks for one)
//   AI_LOCAL_CTX        context window to ask Ollama for (default 32768)
//   AI_LOCAL_TIMEOUT_S  longest wait for one answer (default 900)
//   ANTHROPIC_API_KEY   optional: Claude key (it can also be entered on the page, stored encrypted)
//   AI_CLAUDE_MODEL     default Claude model (default claude-opus-5-5)
import Anthropic from "@anthropic-ai/sdk";
import { one, run } from "../db/index.js";
import { encrypt, decrypt } from "../crypto.js";
import { envNum } from "../config.js";

const env = (n: string) => (process.env[n] ?? "").trim();
export const aiEnv = {
  localUrl: env("AI_LOCAL_URL").replace(/\/+$/, ""),
  localApi: (({ openai: "openai", generate: "generate" } as const)[env("AI_LOCAL_API").toLowerCase() as "openai" | "generate"] ?? "ollama") as "ollama" | "openai" | "generate",
  localModel: env("AI_LOCAL_MODEL") || "qwen3-vl:8b",
  localToken: env("AI_LOCAL_TOKEN"),
  localCtx: Math.max(2048, envNum("AI_LOCAL_CTX", 32768)),
  localTimeoutMs: Math.max(30, envNum("AI_LOCAL_TIMEOUT_S", 900)) * 1000,
  claudeKey: env("ANTHROPIC_API_KEY"),
  claudeModel: env("AI_CLAUDE_MODEL") || "claude-opus-5-5",
};

/** Claude models offered on the page (the most capable first). */
export const CLAUDE_MODELS = [
  { id: "claude-opus-5-5", label: "Claude Opus 5.5 — deep analysis (default)" },
  { id: "claude-fable-5-2", label: "Claude Fable 5.2 — most capable, slowest and most expensive" },
  { id: "claude-sonnet-5-5", label: "Claude Sonnet 5.5 — faster, cheaper" },
  { id: "claude-haiku-5-5", label: "Claude Haiku 5.5 — fastest, cheapest" },
];
/** models that accept server-side fallbacks after a refusal (see the Claude API docs) */
const FALLBACK_MODELS = new Set(["claude-opus-5-5", "claude-fable-5-2", "claude-sonnet-5-5"]);

export type Provider = "local" | "claude";
export interface AiSettings {
  provider: Provider;                // used on the page unless another is picked
  localModel: string;
  claudeModel: string;
  claudeKeyEnc: string | null;       // a key entered on the page (encrypted); ANTHROPIC_API_KEY wins when set
  reports: { daily: boolean; weekly: boolean; monthly: boolean };
  reportProvider: Provider;          // who writes the scheduled reports
  reportHour: number;                // UTC hour the scheduled reports are written
}
const DEFAULTS: AiSettings = {
  provider: "local", localModel: aiEnv.localModel, claudeModel: aiEnv.claudeModel, claudeKeyEnc: null,
  reports: { daily: true, weekly: true, monthly: true }, reportProvider: "local", reportHour: 3,
};

export function aiSettings(): AiSettings {
  const row = one<{ json: unknown }>("SELECT json FROM settings WHERE key='ai'");
  let s: any = {};
  try { s = !row ? {} : typeof row.json === "string" ? JSON.parse(row.json) : row.json; } catch { s = {}; }
  return { ...DEFAULTS, ...s, reports: { ...DEFAULTS.reports, ...(s.reports ?? {}) } };
}
export function saveAiSettings(p: Partial<Omit<AiSettings, "claudeKeyEnc" | "reports">> & { reports?: Partial<AiSettings["reports"]>; claudeKey?: string | null }) {
  const cur = aiSettings();
  const { claudeKey, ...rest } = p;
  const next: AiSettings = { ...cur, ...rest, reports: { ...cur.reports, ...(rest.reports ?? {}) },
    claudeKeyEnc: claudeKey === null ? null : claudeKey ? encrypt(claudeKey.trim()) : cur.claudeKeyEnc };
  run("INSERT INTO settings(key, json) VALUES ('ai', $1) ON CONFLICT(key) DO UPDATE SET json=excluded.json", [JSON.stringify(next)]);
  client = null;
}

const claudeKey = () => aiEnv.claudeKey || decrypt(aiSettings().claudeKeyEnc) || "";
/** what the page shows about each model: whether it is set up and the model name — never its address, kind or token */
export function providerStatus() {
  const s = aiSettings();
  return {
    local: { configured: !!aiEnv.localUrl, model: s.localModel },
    claude: { configured: !!claudeKey(), keyFrom: aiEnv.claudeKey ? "env" : s.claudeKeyEnc ? "page" : null, model: s.claudeModel, models: CLAUDE_MODELS },
  };
}
export const providerReady = (p: Provider) => (p === "local" ? !!aiEnv.localUrl : !!claudeKey());

/** an error to show as it is; statusCode is used by the app's error handler */
export class AiError extends Error { constructor(message: string, public status = 502) { super(message); } get statusCode() { return this.status; } }
export interface AiAnswer { text: string; model: string; tokensIn: number | null; tokensOut: number | null }

/** One answer from the chosen model: a system prompt and one user message in, text out. */
/** `ctx` / `maxTokens`: a smaller context window and a cap on the answer's length (local model; saves time and tokens).
 *  `direct`: answer at once, without a reasoning pass (see askLocal). */
export interface GenOpts { ctx?: number; maxTokens?: number; direct?: boolean }
export async function generate(provider: Provider, system: string, prompt: string, model?: string, opts: GenOpts = {}): Promise<AiAnswer> {
  return provider === "claude" ? askClaude(system, prompt, model) : askLocal(system, prompt, model, opts);
}

// ---------------- local model (Ollama / OpenAI-compatible) ----------------
/** Qwen3 and other reasoning models may write <think>…</think> first: only the answer is kept */
export const stripThinking = (s: string) => s.replace(/<think>[\s\S]*?<\/think>/gi, "").replace(/^[\s\S]*?<\/think>/i, "").trim();

async function askLocal(system: string, prompt: string, model?: string, opts: GenOpts = {}): Promise<AiAnswer> {
  if (!aiEnv.localUrl) throw new AiError("The local model is not set up: add AI_LOCAL_URL (and AI_LOCAL_MODEL) to .env and restart.", 409);
  const m = model || aiSettings().localModel;
  const headers: Record<string, string> = { "content-type": "application/json", ...(aiEnv.localToken ? { authorization: `Bearer ${aiEnv.localToken}` } : {}) };
  const messages = [{ role: "system", content: system }, { role: "user", content: prompt }];
  const options = { temperature: 0.3, num_ctx: opts.ctx ?? aiEnv.localCtx, ...(opts.maxTokens ? { num_predict: opts.maxTokens } : {}) };
  const post = async (url: string, body: unknown, plainOk = false) => {
    const res = await fetch(url, { method: "POST", headers, body: JSON.stringify(body), signal: AbortSignal.timeout(aiEnv.localTimeoutMs) })
      .catch((e) => { throw new AiError(e?.name === "TimeoutError" ? `The local model did not answer within ${aiEnv.localTimeoutMs / 1000} s` : `Cannot reach the local model: ${e?.cause?.code ?? e?.message ?? e}`); });
    const txt = await res.text();
    let j: any = null; try { j = JSON.parse(txt); } catch { /* not JSON */ }
    // a stream sent although stream:false was asked (one JSON object per line): joined into one answer
    if (!j && /^\s*\{/.test(txt)) {
      const parts = txt.split("\n").map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
      if (parts.length) j = { ...parts[parts.length - 1], response: parts.map((p: any) => p.response ?? p.message?.content ?? "").join("") };
    }
    if (!res.ok) {
      // an HTML error page (a proxy's or the server's "Not Found") says nothing useful: name the address instead
      // never the address, nor a proxy's HTML error page
      const why = /^\s*</.test(txt) ? "" : String(j?.error?.message ?? j?.error ?? j?.detail ?? "").slice(0, 200);
      throw new AiError(res.status === 404 ? "Local model not found (HTTP 404)" : `Local model: HTTP ${res.status}${why ? ` ${why}` : ""}`, res.status === 404 ? 404 : 502);
    }
    if (!j && plainOk && txt.trim()) return { response: txt };
    if (!j) throw new AiError("Local model: the answer was not JSON — check AI_LOCAL_URL and AI_LOCAL_API");
    return j;
  };
  // Qwen3 models reason first ("thinking") and some servers ignore think:false — the reasoning then eats the answer's tokens.
  // `direct`: the prompt is sent ready-made (raw) with an empty reasoning block, so the model answers at once. Ollama's
  // /api/generate (or a proxy taking its body); any refusal falls back to the normal request below.
  if (opts.direct && /qwen/i.test(m) && aiEnv.localApi !== "openai") {
    const raw = `<|im_start|>system\n${system}<|im_end|>\n<|im_start|>user\n${prompt}<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n`;
    const url = aiEnv.localApi === "generate" ? aiEnv.localUrl : `${aiEnv.localUrl}/api/generate`;
    const j = await post(url, { model: m, prompt: raw, raw: true, stream: false, keep_alive: "30m", options }, true).catch((e) => { if (/HTTP 429/.test(String(e?.message))) throw e; return null; });   // too many calls: a second one would only add to them
    const text = j && typeof j.response === "string" ? stripThinking(j.response) : "";
    if (text) return { text, model: String(j.model ?? m), tokensIn: j.prompt_eval_count ?? null, tokensOut: j.eval_count ?? null };
  }
  if (aiEnv.localApi === "generate") {
    // one endpoint, Ollama's generate body; the instructions go in the prompt (a proxy may not pass "system" on)
    const base = { model: m, prompt: `${system}\n\n${prompt}`, stream: false };
    const full = { ...base, think: false, keep_alive: "30m", options };
    // the extras (no reasoning pass, a context large enough for the data) are dropped if the proxy refuses them
    const j = await post(aiEnv.localUrl, full, true).catch((e) => (e instanceof AiError && /HTTP (400|422)/.test(e.message) ? post(aiEnv.localUrl, base, true) : Promise.reject(e)));
    const text = j.response ?? j.message?.content ?? j.choices?.[0]?.message?.content ?? j.output ?? j.text ?? j.result;
    if (typeof text !== "string") throw new AiError(`Local model: no answer text in the reply (fields: ${Object.keys(j).slice(0, 8).join(", ") || "none"}) — check AI_LOCAL_API`);
    return { text: stripThinking(text), model: String(j.model ?? m), tokensIn: j.prompt_eval_count ?? j.usage?.prompt_tokens ?? null, tokensOut: j.eval_count ?? j.usage?.completion_tokens ?? null };
  }
  if (aiEnv.localApi === "openai") {
    const base = /\/v1$/.test(aiEnv.localUrl) ? aiEnv.localUrl : `${aiEnv.localUrl}/v1`;
    const j = await post(`${base}/chat/completions`, { model: m, messages, temperature: 0.3, stream: false, ...(opts.maxTokens ? { max_tokens: opts.maxTokens } : {}) });
    return { text: stripThinking(String(j.choices?.[0]?.message?.content ?? "")), model: String(j.model ?? m), tokensIn: j.usage?.prompt_tokens ?? null, tokensOut: j.usage?.completion_tokens ?? null };
  }
  const body = { model: m, messages, stream: false, think: false, keep_alive: "30m", options };
  // `think: false` (no reasoning pass, a direct answer) is refused by models / Ollama versions without the switch: asked again without it
  const j = await post(`${aiEnv.localUrl}/api/chat`, body).catch((e) => (e instanceof AiError && /think/i.test(e.message) ? post(`${aiEnv.localUrl}/api/chat`, { ...body, think: undefined }) : Promise.reject(e)));
  return { text: stripThinking(String(j.message?.content ?? "")), model: String(j.model ?? m), tokensIn: j.prompt_eval_count ?? null, tokensOut: j.eval_count ?? null };
}

/** Models the local server has (Ollama: /api/tags; OpenAI-compatible: /v1/models; a single-endpoint proxy: only AI_LOCAL_MODEL). */
export async function localModels(): Promise<string[]> {
  if (!aiEnv.localUrl) return [];
  if (aiEnv.localApi === "generate") return [aiEnv.localModel];
  const headers: Record<string, string> = aiEnv.localToken ? { authorization: `Bearer ${aiEnv.localToken}` } : {};
  const url = aiEnv.localApi === "openai" ? `${/\/v1$/.test(aiEnv.localUrl) ? aiEnv.localUrl : `${aiEnv.localUrl}/v1`}/models` : `${aiEnv.localUrl}/api/tags`;
  const res = await fetch(url, { headers, signal: AbortSignal.timeout(15000) }).catch((e) => { throw new AiError(`Cannot reach the local model: ${e?.cause?.code ?? e?.message ?? e}`); });
  if (!res.ok) throw new AiError(`Local model: HTTP ${res.status} listing models`);
  const j: any = await res.json().catch(() => ({}));
  return (aiEnv.localApi === "openai" ? (j.data ?? []).map((x: any) => x.id) : (j.models ?? []).map((x: any) => x.name ?? x.model)).filter(Boolean).sort();
}

// ---------------- Claude ----------------
let client: { key: string; c: Anthropic } | null = null;
function claude(): Anthropic {
  const key = claudeKey();
  if (!key) throw new AiError("Claude is not set up: enter an Anthropic API key on the AI insights page (Settings), or set ANTHROPIC_API_KEY in .env.", 409);
  if (!client || client.key !== key) client = { key, c: new Anthropic({ apiKey: key, timeout: 20 * 60_000 }) };
  return client.c;
}

async function askClaude(system: string, prompt: string, model?: string): Promise<AiAnswer> {
  const m = model || aiSettings().claudeModel;
  try {
    // streamed (a long report must not hit the HTTP timeout); adaptive thinking at high effort for a careful analysis;
    // on a policy refusal the API retries on a fallback model by itself ("default" routing), where the model supports it
    const stream = claude().beta.messages.stream({
      model: m, max_tokens: 32000, system, messages: [{ role: "user", content: prompt }],
      thinking: { type: "adaptive" }, output_config: { effort: "high" },
      ...(FALLBACK_MODELS.has(m) ? { betas: ["server-side-fallback-2026-07-01"], fallbacks: "default" as const } : {}),
    });
    const msg = await stream.finalMessage();
    if (msg.stop_reason === "refusal") throw new AiError(`Claude declined this request${msg.stop_details?.explanation ? `: ${msg.stop_details.explanation}` : ""}.`, 422);
    const text = msg.content.map((b) => (b.type === "text" ? b.text : "")).join("").trim();
    if (!text) throw new AiError("Claude returned no text");
    return { text: msg.stop_reason === "max_tokens" ? `${text}\n\n_(The answer was cut at the length limit.)_` : text, model: msg.model,
      tokensIn: msg.usage.input_tokens, tokensOut: msg.usage.output_tokens };
  } catch (e) {
    if (e instanceof AiError) throw e;
    if (e instanceof Anthropic.AuthenticationError) throw new AiError("Claude rejected the API key — check it in Settings.", 401);
    if (e instanceof Anthropic.PermissionDeniedError) throw new AiError(`Claude: this key may not use ${m}.`, 403);
    if (e instanceof Anthropic.NotFoundError) throw new AiError(`Claude: model ${m} not found.`, 404);
    if (e instanceof Anthropic.RateLimitError) throw new AiError("Claude is rate limiting this key — try again in a minute.", 429);
    if (e instanceof Anthropic.BadRequestError) throw new AiError(`Claude: ${e.message}`, 400);
    if (e instanceof Anthropic.APIError) throw new AiError(`Claude API error ${e.status ?? ""}: ${e.message}`);
    if (e instanceof Anthropic.APIConnectionError) throw new AiError("Cannot reach the Claude API (network / proxy).");
    throw e;
  }
}
