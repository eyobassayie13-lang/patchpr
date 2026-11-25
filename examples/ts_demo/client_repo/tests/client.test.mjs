import test from "node:test";
import assert from "node:assert/strict";
import { AIClient } from "../src/aiClient.ts";
import { SummarizerService } from "../src/service.ts";

test("v2 API completion contract verification", async (t) => {
  const originalFetch = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = originalFetch;
  });

  let interceptedPayload = null;
  globalThis.fetch = async (url, options) => {
    assert.match(url.toString(), /\/v1\/completions$/);
    const body = JSON.parse(options.body);
    interceptedPayload = body;

    // v2 API rejects deprecated v1 fields
    if ("max_tokens" in body) {
      return new Response(
        JSON.stringify({ error: "Deprecated parameter: max_tokens has been replaced by max_output_tokens" }),
        { status: 400, headers: { "Content-Type": "application/json" } }
      );
    }
    if ("user" in body) {
      return new Response(
        JSON.stringify({ error: "Deprecated parameter: user has been moved to metadata.user_id" }),
        { status: 400, headers: { "Content-Type": "application/json" } }
      );
    }

    // v2 API success response format
    return new Response(
      JSON.stringify({
        id: "cmpl-v2-mock-123",
        choices: [
          {
            output_text: "Clean, verified TypeScript summary",
            index: 0,
          },
        ],
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };

  const client = new AIClient("http://mock-api.local");
  const service = new SummarizerService(client);

  const result = await service.summarizeText("Hello world", "user_42");
  assert.equal(result, "Clean, verified TypeScript summary");
  assert.equal(interceptedPayload.max_output_tokens, 150);
  assert.deepEqual(interceptedPayload.metadata, { user_id: "user_42" });
});
