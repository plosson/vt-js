#!/usr/bin/env bun
// Prints a VirusTotal report for a file hash using the convenience helpers.
//
// Usage:
//   VT_API_KEY=... bun examples/file_report.ts <sha256|sha1|md5>
//
// Example:
//   bun examples/file_report.ts 24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c

import { Client, type FileRelationship } from "../src/index.ts";

const apiKey = Bun.env.VT_API_KEY;
if (!apiKey) {
  console.error("Set VT_API_KEY (e.g. in .env) to run this example.");
  process.exit(1);
}

const hash = Bun.argv[2];
if (!hash) {
  console.error("Usage: bun examples/file_report.ts <sha256|sha1|md5>");
  process.exit(1);
}

const client = new Client(apiKey, { agent: "ke-vt-example" });

// 1. The file object.
const f = await client.getFile(hash);
const stats = f.get("last_analysis_stats") as Record<string, number> | undefined;

console.log(`# ${f.get("meaningful_name") ?? f.id}`);
console.log(`type:        ${f.get("type_description")} (${f.get("size")} bytes)`);
console.log(`sha256:      ${f.get("sha256")}`);
console.log(`detections:  ${stats?.malicious ?? "?"} malicious / ${stats?.undetected ?? "?"} undetected`);
console.log(`label:       ${(f.get("popular_threat_classification") as any)?.suggested_threat_label ?? "n/a"}`);
console.log(`reputation:  ${f.get("reputation")}`);
console.log(`first seen:  ${f.first_submission_date ?? "n/a"}`);
console.log(`submissions: ${f.get("times_submitted")}`);

// 2. A few relationships (pivots).
const relationships: FileRelationship[] = [
  "contacted_domains",
  "contacted_ips",
  "dropped_files",
];
for (const name of relationships) {
  const ids: string[] = [];
  try {
    for await (const obj of client.fileRelationship(hash, name, { limit: 5 })) {
      ids.push(obj.id!);
    }
  } catch (err) {
    console.log(`\n${name}: (unavailable — ${(err as Error).message})`);
    continue;
  }
  console.log(`\n${name} (${ids.length} shown):`);
  for (const id of ids) {
    console.log(`  - ${id}`);
  }
}

// 3. Sandbox behaviour summary (MITRE techniques, if any).
try {
  const summary = (await client.fileBehaviourSummary(hash)) as {
    mitre_attack_techniques?: { id: string; signature_description?: string }[];
  };
  const techniques = summary.mitre_attack_techniques ?? [];
  console.log(`\nMITRE ATT&CK techniques (${techniques.length}):`);
  for (const t of techniques.slice(0, 8)) {
    console.log(`  - ${t.id} ${t.signature_description ?? ""}`.trimEnd());
  }
} catch (err) {
  console.log(`\nbehaviour summary: (unavailable — ${(err as Error).message})`);
}

await client.close();
