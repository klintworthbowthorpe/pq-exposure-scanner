# Ethereum Post-Quantum (PQ) Exposure Scanner

Zero-dependency static web scanner and client assessment toolkit grounded in the Ethereum Foundation's public [`ethereum/pq-chain-analysis`](https://github.com/ethereum/pq-chain-analysis) census and verified mainnet findings (`2026-12-22`).

> **Migration Assessment Services**
> - **PQ Triage Scan:** **$3,000** (48–72h · up to 5 contracts, precompile/ecrecover map, PQ-pattern tagging)
> - **Migration Blueprint:** **$7,500** (5–7d · full call-graph, upgrade paths, ERC-1271/ERC-7913 design spec)
> - **Full PQ Readiness Audit:** **$15,000** (10–14d · multi-chain suite, timelock runbook, EIP-8151 readiness)
> - **Settlement:** USDC multisig · **Contact:** [klintworthbowthorpe.xyz](https://klintworthbowthorpe.xyz) · `hello@klintworthbowthorpe.cv`

## What's Inside

- `index.html` / `styles.css` / `app.js` — Interactive static browser scanner featuring:
  - Headline census figures verbatim from `ethereum/pq-chain-analysis/main/REPORT.md` (787k active addresses, 32.2M txs, ~$1.3T moved, 43 immutable+sole contracts, ~$34B ECDSA-only `permit` supply)
  - Searchable & filterable dataset of **10 real mainnet contracts** pulled verbatim from `findings/*.md` (1inch, Polygon AgglayerBridge, Snowbridge, Clipper, BitSafe, Brevis, thirdweb, AAVE/ETH Fee Verifier, ImmutableX, Abstraxn)
  - **100% local Solidity/source heuristic pre-screener** detecting `ecrecover`, `ECDSA.recover`, `permit`, BN254 (`0x06–0x08`), KZG (`0x0a`), BLS12-381 (`0x0b–0x11`), P-256 (`0x100`), `modexp` (`0x05`), and missing `ERC-1271` / `code.length == 0` guards — generates a copyable Markdown triage brief with pricing tier recommendation
- `data/pq-sample-data.json` — Verified structured findings + pricing anchors
- `REPORT_TEMPLATE.md` — Ready-to-deliver client migration assessment report template
- `scripts/validate.mjs` — Zero-dependency validation & unit test suite (`npm test`)

## Verify Locally

```bash
npm test
```

Open `index.html` in any browser (or serve via `python3 -m http.server 8081`). Zero build step, zero external dependencies, zero wallet connection required.

## Disclaimer

This scanner embeds a curated 10-contract subset of public research findings from `ethereum/pq-chain-analysis` for educational and triage scoping purposes. The local source heuristic is a fast pre-screen — not a formal cryptographic or security audit. Full assessments verify live bytecode, proxy slots, and archive-node state.
