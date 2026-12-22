// Zero-dependency Ethereum Post-Quantum (PQ) exposure scanner.
// Uses safe DOM APIs (textContent) only; zero external libraries.

export const HEURISTIC_RULES = [
  {
    id: "ecrecover",
    label: "ECDSA / ecrecover (0x01)",
    pattern: /\b(ecrecover|ECDSA\.recover|ECDSA\.tryRecover|SignatureChecker)\b/i,
    severity: "HIGH",
    pqTag: "PQ-1 / PQ-2 / PQ-4 / PQ-5",
    note: "Relies on secp256k1 ECDSA signatures; vulnerable to quantum key recovery if exposed or immutable."
  },
  {
    id: "permit",
    label: "EIP-2612 Permit Signature Path",
    pattern: /\b(permit\s*\(|DOMAIN_SEPARATOR|PERMIT_TYPEHASH)\b/i,
    severity: "MEDIUM",
    pqTag: "PQ-19",
    note: "Signed permit shortcuts break for accounts that migrate to real code unless ERC-1271 fallback is supported."
  },
  {
    id: "bn254",
    label: "BN254 Pairing Precompile (0x06–0x08)",
    pattern: /\b(0x06|0x07|0x08|ecAdd|ecMul|ecPairing|fflonk|checkSignatures)\b/i,
    severity: "MEDIUM",
    pqTag: "PQ-6 / PQ-7",
    note: "Pairing-based SNARK or BLS curve flagged under classical-exposure and quantum-exposure advisories."
  },
  {
    id: "kzg",
    label: "KZG Blob Commitment (0x0a)",
    pattern: /\b(0x0a|pointEvaluation|verifyKzg)\b/i,
    severity: "MEDIUM",
    pqTag: "PQ-8",
    note: "KZG opening relies on a pre-quantum ceremony/curve; isolate behind an upgradeable verifier setter."
  },
  {
    id: "bls12381",
    label: "BLS12-381 Precompiles (0x0b–0x11)",
    pattern: /\b(0x0b|0x0c|0x0d|0x0e|0x0f|0x10|0x11|BLS12)\b/i,
    severity: "MEDIUM",
    pqTag: "PQ-6 / PQ-25",
    note: "BLS12-381 signature/pairing operations require a post-quantum migration plan."
  },
  {
    id: "p256",
    label: "P-256 Passkey Precompile (0x100)",
    pattern: /\b(0x100|P256|secp256r1|WebAuthn)\b/i,
    severity: "MEDIUM",
    pqTag: "PQ-9",
    note: "P-256 passkeys are not quantum-resistant; pair with hybrid or future PQ account validation."
  },
  {
    id: "modexp",
    label: "RSA / modexp (0x05)",
    pattern: /\b(0x05|modexp|rsaVerify)\b/i,
    severity: "MEDIUM",
    pqTag: "PQ-10",
    note: "RSA verification over modexp is breakable by Shor's algorithm; verify whether issuer keys are swappable."
  }
];

export function analyzeSnippet(source) {
  const text = String(source || "");
  if (!text.trim()) {
    return { riskLevel: "LOW", hits: [], hasErc1271: false, hasCodeCheck: false, recommendedTier: "$3,000", markdownBrief: "" };
  }

  const hits = HEURISTIC_RULES.filter((r) => r.pattern.test(text));
  const hasErc1271 = /\b(isValidSignature|ERC1271|1271|ERC7913|7913)\b/i.test(text);
  const hasCodeCheck = /\bcode\.length\s*==\s*0\b|\bextcodesize\b/i.test(text);
  const hasUpgradeSetter = /\b(updateVerifier|upgradeTo|addNewRollupType|addSigner)\b/i.test(text);

  let riskLevel = "LOW";
  if (hits.some((h) => h.id === "ecrecover") && !hasErc1271 && !hasCodeCheck) {
    riskLevel = "HIGH";
  } else if (hits.length >= 2) {
    riskLevel = "MEDIUM";
  } else if (hits.length === 1) {
    riskLevel = "MEDIUM";
  }

  let recommendedTier = "$3,000";
  if (hits.length >= 3 || (hits.some((h) => h.id === "bn254" || h.id === "bls12381" || h.id === "kzg") && hits.some((h) => h.id === "ecrecover"))) {
    recommendedTier = "$15,000";
  } else if (riskLevel === "HIGH" || hits.length === 2 || !hasUpgradeSetter) {
    if (hits.length > 0) recommendedTier = "$7,500";
  }

  const lines = [
    `## Local PQ Pre-Screen Summary`,
    `- **Estimated Risk:** ${riskLevel}`,
    `- **ERC-1271 / ERC-7913 Detected:** ${hasErc1271 ? "Yes" : "No"}`,
    `- **Code-Length Guard Detected:** ${hasCodeCheck ? "Yes" : "No"}`,
    `- **Recommended Assessment Tier:** ${recommendedTier}`,
    `- **Hits (${hits.length}):**`,
    ...hits.map((h) => `  - **${h.label}** (\`${h.pqTag}\`): ${h.note}`),
    ``,
    `Contact: https://klintworthbowthorpe.xyz | hello@klintworthbowthorpe.cv`
  ];

  return {
    riskLevel,
    hits,
    hasErc1271,
    hasCodeCheck,
    hasUpgradeSetter,
    recommendedTier,
    markdownBrief: lines.join("\n")
  };
}

function formatUsd(n) {
  if (!n) return "$0";
  if (n >= 1e6) return `$${(n / 1e6).toFixed(2)}M`;
  if (n >= 1e3) return `$${Math.round(n / 1e3)}k`;
  return `$${n}`;
}

function shortAddr(addr) {
  return `${addr.slice(0, 6)}…${addr.slice(-4)}`;
}

async function initUI() {
  const el = (id) => document.getElementById(id);
  let data;
  try {
    const res = await fetch("./data/pq-sample-data.json");
    data = await res.json();
  } catch {
    el("findingsBody").textContent = "Serve this directory over HTTP (e.g. python3 -m http.server) to load data/pq-sample-data.json.";
    return;
  }

  // Render census stats
  const c = data.census;
  const statPairs = [
    [c.activeAddresses, "Active PQ-exposed addresses / yr"],
    [c.transactionsPerYear, "Transactions hitting EC precompiles"],
    [c.valueMovedUsd, "Annual value moved"],
    [String(c.curatedLargestApps), "Largest apps curated by EF"],
    [String(c.immutableAndSole), "Immutable + sole ECDSA"],
    [c.ecdsaOnlyPermitSupplyUsd, "ECDSA-only permit token supply"]
  ];
  const statsBox = el("censusStats");
  for (const [num, lbl] of statPairs) {
    const card = document.createElement("div");
    card.className = "stat";
    const n = document.createElement("div");
    n.className = "num";
    n.textContent = num;
    const l = document.createElement("div");
    l.className = "lbl";
    l.textContent = lbl;
    card.append(n, l);
    statsBox.append(card);
  }

  // Render pricing tiers
  const pGrid = el("pricingGrid");
  for (const t of data.pricingTiers) {
    const card = document.createElement("div");
    card.className = "tier";
    const name = document.createElement("div");
    name.style.fontWeight = "700";
    name.textContent = t.name;
    const price = document.createElement("div");
    price.className = "price";
    price.textContent = t.price;
    const time = document.createElement("div");
    time.className = "time";
    time.textContent = t.turnaround;
    const scope = document.createElement("div");
    scope.style.fontSize = "0.84rem";
    scope.style.color = "var(--muted)";
    scope.textContent = t.scope;
    card.append(name, price, time, scope);
    pGrid.append(card);
  }

  const renderDetail = (item) => {
    const box = el("findingDetail");
    box.textContent = "";
    const title = document.createElement("strong");
    title.textContent = `[${item.severity}] ${item.project} · ${item.name} — ${item.title}`;
    const meta = document.createElement("div");
    meta.style.cssText = "font-size:0.82rem;color:var(--muted);margin:4px 0;";
    meta.textContent = `Pattern: ${item.pattern} · Category: ${item.category} · Upgradeable: ${item.upgradeable} · Status: ${item.status} · As of: ${item.asOf}`;
    const pre = document.createElement("pre");
    pre.textContent = `// ${item.codeRef}\n${item.codeEvidence}`;
    const action = document.createElement("div");
    action.style.fontSize = "0.86rem";
    action.textContent = `Upgrade path: ${item.action}`;
    const links = document.createElement("div");
    links.style.cssText = "margin-top:8px;font-size:0.82rem;";
    const a1 = document.createElement("a");
    a1.href = `https://etherscan.io/address/${item.address}#code`;
    a1.target = "_blank";
    a1.rel = "noopener noreferrer";
    a1.textContent = `Etherscan (${item.address})`;
    const sep = document.createTextNode("  ·  ");
    const a2 = document.createElement("a");
    a2.href = `https://github.com/ethereum/pq-chain-analysis/blob/main/findings/${item.id}.md`;
    a2.target = "_blank";
    a2.rel = "noopener noreferrer";
    a2.textContent = "Source Finding Card";
    links.append(a1, sep, a2);
    box.append(title, meta, pre, action, links);
  };

  const renderTable = () => {
    const q = el("searchInput").value.trim().toLowerCase();
    const sev = el("severityFilter").value;
    const cat = el("categoryFilter").value;
    const body = el("findingsBody");
    body.textContent = "";

    const rows = data.findings.filter((f) => {
      if (sev !== "ALL" && f.severity !== sev) return false;
      if (cat !== "ALL" && f.category !== cat) return false;
      if (!q) return true;
      return `${f.project} ${f.name} ${f.address} ${f.pattern} ${f.title}`.toLowerCase().includes(q);
    });

    if (rows.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.textContent = "No matching findings in this 10-contract sample.";
      tr.append(td);
      body.append(tr);
      return;
    }

    for (const item of rows) {
      const tr = document.createElement("tr");
      tr.className = "finding-row";
      tr.addEventListener("click", () => renderDetail(item));

      const c1 = document.createElement("td");
      const b = document.createElement("strong");
      b.textContent = item.name;
      const sub = document.createElement("div");
      sub.style.cssText = "font-size:0.76rem;color:var(--muted);";
      sub.textContent = item.project;
      c1.append(b, sub);

      const c2 = document.createElement("td");
      c2.className = "mono";
      c2.textContent = shortAddr(item.address);

      const c3 = document.createElement("td");
      c3.className = "mono";
      c3.textContent = item.pattern;

      const c4 = document.createElement("td");
      const pill = document.createElement("span");
      pill.className = `pill sev-${item.severity}`;
      pill.textContent = item.severity;
      c4.append(pill);

      const c5 = document.createElement("td");
      c5.textContent = item.upgradeable;

      const c6 = document.createElement("td");
      c6.textContent = formatUsd(item.valueHeldUsd);

      const c7 = document.createElement("td");
      c7.className = "mono";
      c7.textContent = item.recommendedTier;

      tr.append(c1, c2, c3, c4, c5, c6, c7);
      body.append(tr);
    }
  };

  let lastBrief = "";
  const runScan = () => {
    const res = analyzeSnippet(el("snippetInput").value);
    lastBrief = res.markdownBrief;
    const out = el("scanResult");
    out.style.display = "block";
    out.textContent = "";

    const head = document.createElement("div");
    head.style.fontWeight = "700";
    head.textContent = `Risk: ${res.riskLevel} · Hits: ${res.hits.length} · ERC-1271: ${res.hasErc1271 ? "Yes" : "No"} · Recommended Tier: ${res.recommendedTier}`;
    out.append(head);

    if (res.hits.length === 0) {
      const p = document.createElement("div");
      p.style.cssText = "font-size:0.84rem;color:var(--muted);margin-top:4px;";
      p.textContent = "No pre-quantum precompile or ECDSA keywords detected in this snippet.";
      out.append(p);
      return;
    }

    const ul = document.createElement("ul");
    ul.style.cssText = "margin:8px 0 0;padding-left:18px;font-size:0.84rem;";
    for (const h of res.hits) {
      const li = document.createElement("li");
      li.textContent = `${h.label} (${h.pqTag}) — ${h.note}`;
      ul.append(li);
    }
    out.append(ul);
  };

  el("searchInput").addEventListener("input", renderTable);
  el("severityFilter").addEventListener("change", renderTable);
  el("categoryFilter").addEventListener("change", renderTable);
  el("scanBtn").addEventListener("click", runScan);
  el("loadSampleBtn").addEventListener("click", () => {
    el("snippetInput").value = [
      "function verifySettlement(bytes32 digest, bytes calldata sig, bytes calldata proof) external {",
      "    address signer = ECDSA.recover(digest, sig);",
      "    require(signer == designatedOperator, 'bad signer');",
      "    bool ok;",
      "    assembly { ok := staticcall(gas(), 0x08, add(proof, 32), 0x180, 0x00, 0x20) }",
      "    require(ok, 'bad pairing');",
      "}"
    ].join("\n");
    runScan();
  });
  el("copyBriefBtn").addEventListener("click", async () => {
    if (!lastBrief) runScan();
    try {
      await navigator.clipboard.writeText(lastBrief);
      el("copyBriefBtn").textContent = "Copied!";
      setTimeout(() => { el("copyBriefBtn").textContent = "Copy Markdown Brief"; }, 1200);
    } catch {
      el("copyBriefBtn").textContent = "Copy unavailable";
    }
  });

  renderTable();
  if (data.findings[0]) renderDetail(data.findings[0]);
}

if (typeof document !== "undefined") {
  initUI();
}
