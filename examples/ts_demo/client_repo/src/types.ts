export interface CompletionRequest {
  model: string;
  prompt: string;
  max_tokens?: number;
  user?: string | null;
}

export interface Choice {
  text: string;
  index: number;
}

export interface CompletionResponse {
  id: string;
  choices: Choice[];
}
