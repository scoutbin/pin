import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";

const res = await fetch("https://example.com/");
const page = await res.text();
const input = readFileSync("input.txt", "utf8");
const os = execFileSync("uname", ["-s"], { encoding: "utf8" }).trim();

mkdirSync("out", { recursive: true });
writeFileSync(
  "out/summary.txt",
  `status ${res.status}, ${page.length} bytes, ${input.split("\n").length} input lines, on ${os}\n`,
);
console.log(readFileSync("out/summary.txt", "utf8").trim());
