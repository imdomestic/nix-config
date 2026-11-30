import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const piIdentity = "You are a coding assistant running inside pi, a coding agent harness. Help users inspect files, run commands, and modify code.";

export default function installAntigravityPrompt(pi: ExtensionAPI, agyModelIds: readonly string[] = []): void {
  const agyModels = new Set(agyModelIds);
  const isAgy = (model: { provider: string; id: string } | undefined) => model?.provider === "agy" && agyModels.has(model.id);
  pi.on("before_agent_start", (event, ctx) => {
    if (isAgy(ctx.model)) {
      const options = event.systemPromptOptions;
      if (options.customPrompt !== undefined || options.forceSystemPrompt !== undefined) return;
      if (event.systemPrompt !== piIdentity && !event.systemPrompt.startsWith(`${piIdentity}\n\n`)) return;
      // Keep project context and real tool declarations; docs/agy-proxy.md.
      options.customPrompt = "you are a coding assistant";
    }
  });
  pi.on("before_provider_headers", (event, ctx) => {
    if (isAgy(ctx.model)) event.headers["X-Agy-Session-Id"] = ctx.sessionManager.getSessionId();
  });
}
