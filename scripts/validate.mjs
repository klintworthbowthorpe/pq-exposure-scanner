import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { analyzeSnippet } from "../app.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const required = [
  "package.json",
  "LICENSE",
  "README.md",
  "REPORT_TEMPLATE.md",
  "index.html",
  "styles.css",
  "app.js",
  "data/pq-sample-data.json"
];

for (const f of required) {
  assert.ok(fs.existsSync(path.join(root, f)), `Missing required file: ${f}`);
}

const data = JSON.parse(fs.readFileSync(path.join(root, "data/pq-sample-data.json"), "utf8"));
assert.equal(data.findings.length, 10, "Expected 10 real mainnet contract findings");
assert.equal(data.pricingTiers.length, 3, "Expected 3 pricing tiers ($3k/$7.5k/$15k)");

const validSev = new Set(["HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]);
const validCat = new Set(["quantum-exposure", "classical-exposure", "migration-notice"]);
const seenAddrs = new Set();

for (const item of data.findings) {
  assert.match(item.address, /^0x[a-fA-F0-9]{40}$/, `Invalid address: ${item.address}`);
  assert.ok(!seenAddrs.has(item.address.toLowerCase()), `Duplicate address: ${item.address}`);
  seenAddrs.add(item.address.toLowerCase());
  assert.ok(validSev.has(item.severity), `Invalid severity: ${item.severity}`);
  assert.ok(validCat.has(item.category), `Invalid category: ${item.category}`);
  assert.match(item.pattern, /^PQ-\d+$/, `Invalid pattern: ${item.pattern}`);
  assert.ok(item.codeEvidence && item.action, `Missing codeEvidence/action for ${item.id}`);
}

// Unit test local Solidity heuristic pre-screener
const vuln = analyzeSnippet("address s = ECDSA.recover(h, sig); staticcall(gas(), 0x08, 0, 0, 0, 0);");
assert.equal(vuln.riskLevel, "HIGH");
assert.equal(vuln.hasErc1271, false);
assert.equal(vuln.recommendedTier, "$15,000");

const safe = analyzeSnippet("function check() pure returns (bool) { return true; }");
assert.equal(safe.hits.length, 0);
assert.equal(safe.recommendedTier, "$3,000");

const banned = [/@gmail\.com/i, /linkedin\.com/i, /¥99/, /砖块儿/];
for (const f of required) {
  const txt = fs.readFileSync(path.join(root, f), "utf8");
  for (const rx of banned) {
    assert.ok(!rx.test(txt), `Compliance violation (${rx}) in ${f}`);
  }
}

console.log("PASS: pq-exposure-scanner (10 real mainnet findings, 3 pricing tiers, heuristic tests, compliance scan)");
