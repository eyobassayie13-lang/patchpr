import type { CompletionRequest, CompletionResponse } from "./types.ts";

export class AIClient {
  baseUrl: string;

  constructor(baseUrl: string = "https://api.example.com") {
    this.baseUrl = baseUrl;
  }

  async createCompletion(req: CompletionRequest): Promise<CompletionResponse> {
    const payload: Record<string, any> = {
      model: req.model,
      prompt: req.prompt,
    };
    if (req.max_tokens !== undefined) {
      payload.max_tokens = req.max_tokens;
    }
    if (req.user) {
      payload.user = req.user;
    }

    const res = await fetch(`${this.baseUrl}/v1/completions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    if (!res.ok) {
      throw new Error(`HTTP ${res.status}: ${await res.text()}`);
    }

    return (await res.json()) as CompletionResponse;
  }
}
