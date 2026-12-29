#!/usr/bin/env node
// The end-to-end-encryption command line: `end-to-end-encryption <command>` (see runCommand).
import { runCommand } from "@sharadox/end-to-end-encryption-web-library/command";

process.exitCode = await runCommand(process.argv.slice(2), {
  environment: process.env,
  outputIsTerminal: process.stdout.isTTY === true,
  output: (text) => console.log(text),
  error: (text) => console.error(text),
});
