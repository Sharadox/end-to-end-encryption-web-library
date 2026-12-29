/** What `runCommand` runs with: the environment, a `fetch`, and where to write. */
export type CommandOptions = {
  environment: Record<string, string | undefined>;
  fetch?: typeof fetch;
  /** Whether `output` reaches a terminal: `agent-key-create` then refuses to print the private keys. */
  outputIsTerminal?: boolean;
  /** One JSON answer per line. */
  output: (text: string) => void;
  error: (text: string) => void;
};
