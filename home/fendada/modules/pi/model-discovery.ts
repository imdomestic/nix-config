import { readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";

type JsonObject = Record<string, unknown>;
type Model = JsonObject & { id: string };
type DiscoveryProvider = {
  apiKeyFile?: string;
  defaultInput?: string[];
  defaultReasoning?: boolean;
  defaultContextWindow?: number;
  defaultMaxTokens?: number;
};

type DiscoveryConfig = { providers: Record<string, DiscoveryProvider> };

const zeroCost = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 };
const requestTimeoutMs = 4000;

function asObject(value: unknown): JsonObject | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as JsonObject
    : undefined;
}

function positiveNumber(...values: unknown[]): number | undefined {
  for (const value of values) {
    if (typeof value === "number" && Number.isFinite(value) && value > 0) return value;
  }
  return undefined;
}

function catalogEntries(payload: unknown): JsonObject[] {
  if (Array.isArray(payload)) return payload.map(asObject).filter((value): value is JsonObject => !!value);
  const object = asObject(payload);
  if (!object) return [];
  const entries = Array.isArray(object.data) ? object.data : object.models;
  return Array.isArray(entries)
    ? entries.map(asObject).filter((value): value is JsonObject => !!value)
    : [];
}

function modelInput(entry: JsonObject): string[] | undefined {
  const architecture = asObject(entry.architecture);
  const modalities = entry.input ?? entry.input_modalities ?? entry.modalities ?? architecture?.input_modalities;
  if (!Array.isArray(modalities)) return undefined;
  const input = modalities.filter((value): value is string => value === "text" || value === "image");
  return input.includes("text") ? input : input.length > 0 ? ["text", ...input] : undefined;
}

function familyMetadata(id: string): JsonObject {
  const normalizedId = id.toLowerCase();
  if (!normalizedId.startsWith("muse-glimmer")) return {};

  return {
    compat: {
      supportsReasoningEffort: true,
      thinkingFormat: "openai",
    },
    thinkingLevelMap: normalizedId.includes("uncensored")
      ? { off: "none", minimal: null, low: "low", medium: "medium", high: "high", xhigh: "xhigh", max: null }
      : { off: null, minimal: null, low: "low", medium: "medium", high: "high", xhigh: "xhigh", max: null },
  };
}

function mergeDiscoveredModel(
  entry: JsonObject,
  hint: Model | undefined,
  defaults: DiscoveryProvider,
): Model | undefined {
  const id = typeof entry.id === "string" ? entry.id : undefined;
  if (!id) return undefined;

  const metadata = asObject(entry.metadata);
  const reasoning = typeof entry.reasoning === "boolean"
    ? entry.reasoning
    : typeof metadata?.reasoning === "boolean"
      ? metadata.reasoning
      : hint?.reasoning ?? defaults.defaultReasoning ?? false;

  const family = familyMetadata(id);
  const familyCompat = asObject(family.compat);
  const hintCompat = asObject(hint?.compat);

  return {
    ...family,
    ...hint,
    id,
    ...(familyCompat || hintCompat ? { compat: { ...familyCompat, ...hintCompat } } : {}),
    name: typeof entry.name === "string" ? entry.name : hint?.name ?? id,
    reasoning,
    input: hint?.input ?? modelInput(entry) ?? defaults.defaultInput ?? ["text"],
    cost: hint?.cost ?? zeroCost,
    contextWindow: hint?.contextWindow ?? positiveNumber(
      entry.contextWindow,
      entry.context_window,
      entry.context_length,
      entry.max_model_len,
      metadata?.context_length,
    ) ?? defaults.defaultContextWindow ?? 32768,
    maxTokens: hint?.maxTokens ?? positiveNumber(
      entry.maxTokens,
      entry.max_tokens,
      entry.max_output_tokens,
      metadata?.max_output_tokens,
    ) ?? defaults.defaultMaxTokens ?? 8192,
  };
}

async function readJson<T>(path: string): Promise<T> {
  return JSON.parse(await readFile(path, "utf8")) as T;
}

async function discoverModels(
  providerId: string,
  provider: JsonObject,
  defaults: DiscoveryProvider,
  fallback: Model[],
  parentSignal?: AbortSignal,
): Promise<Model[]> {
  const baseUrl = typeof provider.baseUrl === "string" ? provider.baseUrl.replace(/\/+$/, "") : undefined;
  if (!baseUrl) return fallback;

  try {
    const signal = parentSignal
      ? AbortSignal.any([parentSignal, AbortSignal.timeout(requestTimeoutMs)])
      : AbortSignal.timeout(requestTimeoutMs);
    const headers: Record<string, string> = { Accept: "application/json" };
    if (defaults.apiKeyFile) {
      const apiKey = (await readFile(defaults.apiKeyFile, "utf8")).trim();
      if (apiKey) headers.Authorization = "Bearer " + apiKey;
    }

    const response = await fetch(baseUrl + "/models", { headers, signal });
    if (!response.ok) throw new Error("catalog request failed with HTTP " + response.status);
    const entries = catalogEntries(await response.json());
    const hints = new Map(
      (Array.isArray(provider.models) ? provider.models : [])
        .map(asObject)
        .filter((model): model is JsonObject => !!model && typeof model.id === "string")
        .map((model) => [model.id as string, model as Model]),
    );
    const discovered = entries
      .map((entry) => mergeDiscoveredModel(entry, typeof entry.id === "string" ? hints.get(entry.id) : undefined, defaults))
      .filter((model): model is Model => !!model);

    if (discovered.length === 0) throw new Error("catalog returned no model IDs");
    return discovered;
  } catch (error) {
    if (parentSignal?.aborted) return fallback;
    const message = error instanceof Error ? error.message : "unknown error";
    if (error instanceof Error && error.name === "AbortError") {
      console.warn("[pi-model-discovery] " + providerId + ": catalog request timed out; keeping the configured fallback catalog");
    } else {
      console.warn("[pi-model-discovery] " + providerId + ": " + message + "; keeping the configured fallback catalog");
    }
    return fallback;
  }
}

export default async function (pi: {
  registerProvider: (name: string, config: JsonObject) => void;
}) {
  const agentDir = process.env.PI_CODING_AGENT_DIR || join(homedir(), ".pi", "agent");
  const [modelsConfig, discoveryConfig] = await Promise.all([
    readJson<{ providers?: Record<string, JsonObject> }>(join(agentDir, "models.json")),
    readJson<DiscoveryConfig>(join(agentDir, "model-discovery.json")),
  ]);

  const registrations = await Promise.all(Object.entries(discoveryConfig.providers).map(async ([providerId, defaults]) => {
    const provider = modelsConfig.providers?.[providerId];
    if (!provider) return undefined;
    const fallback = Array.isArray(provider.models)
      ? provider.models.map(asObject).filter((model): model is Model => !!model && typeof model.id === "string")
      : [];
    const models = await discoverModels(providerId, provider, defaults, fallback);
    return {
      providerId,
      config: {
        ...provider,
        models,
        async refreshModels({ signal }: { signal: AbortSignal }) {
          return discoverModels(providerId, provider, defaults, fallback, signal);
        },
      },
    };
  }));

  for (const registration of registrations) {
    if (registration) pi.registerProvider(registration.providerId, registration.config);
  }
}
