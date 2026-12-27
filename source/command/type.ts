/** What `runCommand` runs with: the environment, the home folder, a `fetch`, and where to write. */
export type CommandOptions = {
  environment: Record<string, string | undefined>;
  home?: string;
  fetch?: typeof fetch;
  /** One JSON answer per line. */
  output: (text: string) => void;
  error: (text: string) => void;
};
