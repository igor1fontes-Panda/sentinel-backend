#!/usr/bin/env node
/**
 * TypeScript 7.1 speculative check.
 *
 * Validates proposed file changes in memory, using the TypeScript 7.1
 * programmatic compiler API, without writing anything to disk.
 *
 * Usage:
 *   node scripts/ts-check-proposal.mjs proposal.json
 *
 * proposal.json is a JSON object of { "relative/or/absolute/file.ts": "full new content" }.
 * It is checked on top of the real project (host filesystem, tsconfig.json in the current
 * directory and node_modules). Only diagnostics that are new compared to the current
 * files are reported.
 *
 * Exit code: 0 = no new type errors, 1 = new type errors, 2 = bad usage or setup.
 */
import { existsSync, readFileSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";

import { createFileSystemLayer } from "typescript/fs";
import { API, formatDiagnosticsWithColorAndContext } from "typescript/sync";

const root = process.cwd();
const args = process.argv.slice(2);
const asJson = args.includes("--json");
const input = args.find((a) => !a.startsWith("--"));

if (!input) {
  console.error("Usage: node scripts/ts-check-proposal.mjs proposal.json [--json]");
  process.exit(2);
}

const tsconfig = resolve(root, "tsconfig.json");
if (!existsSync(tsconfig)) {
  console.error("tsconfig.json not found in " + root);
  process.exit(2);
}

let proposal;
try {
  proposal = JSON.parse(readFileSync(resolve(root, input), "utf8"));
} catch (error) {
  console.error("Cannot read proposal JSON: " + error.message);
  process.exit(2);
}

const entries = Object.entries(proposal).map(([name, content]) => [
  isAbsolute(name) ? name : resolve(root, name),
  String(content),
]);

if (entries.length === 0) {
  console.error("Proposal JSON has no files.");
  process.exit(2);
}

function describe(diagnostic) {
  const fileName = diagnostic.file?.fileName ?? diagnostic.fileName ?? "";
  const key = fileName + ":" + diagnostic.code + ":" + diagnostic.start;
  return key;
}

using api = new API();
using base = api.createSnapshot({ openProjects: [tsconfig] });
const project = base.getConfiguredProject(tsconfig);

if (!project) {
  console.error("Could not load TypeScript project at " + tsconfig);
  process.exit(2);
}

const baseProgram = base.getProgram(project.id);
const baseline = new Set(
  baseProgram
    ? [...baseProgram.getSyntacticDiagnostics(), ...baseProgram.getSemanticDiagnostics()].map(describe)
    : [],
);

using speculative = base.update({
  fileSystem: createFileSystemLayer(entries),
  ...(baseProgram ? { ensurePrograms: [baseProgram.id] } : {}),
});
const program = speculative.getProgram(project.id);

if (!program) {
  console.error("Could not build the speculative program.");
  process.exit(2);
}

const diagnostics = [
  ...program.getSyntacticDiagnostics(),
  ...program.getSemanticDiagnostics(),
].filter((diagnostic) => !baseline.has(describe(diagnostic)));

if (asJson) {
  console.log(
    JSON.stringify(
      diagnostics.map((d) => ({
        code: d.code,
        message: typeof d.messageText === "string" ? d.messageText : d.messageText.messageText,
        file: d.file?.fileName ?? null,
        start: d.start ?? null,
      })),
      null,
      2,
    ),
  );
} else if (diagnostics.length === 0) {
  console.log("OK: proposal has no new TypeScript errors (" + entries.length + " file checked).");
} else {
  console.log(formatDiagnosticsWithColorAndContext(diagnostics, api));
  console.log("REJECTED: " + diagnostics.length + " new TypeScript error(s).");
}

process.exit(diagnostics.length === 0 ? 0 : 1);
