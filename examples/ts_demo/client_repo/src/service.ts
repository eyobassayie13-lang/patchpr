import { AIClient } from "./aiClient.ts";

export class SummarizerService {
  client: AIClient;

  constructor(client: AIClient) {
    this.client = client;
  }

  async summarizeText(prompt: string, userId?: string): Promise<string> {
    const response = await this.client.createCompletion({
      model: "gpt-4o",
      prompt,
      max_tokens: 150,
      user: userId,
    });

    return response.choices[0]?.text ?? "";
  }
}
