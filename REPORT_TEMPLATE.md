# Post-Quantum (PQ) & EIP-8151 Migration Assessment Report

> **Client:** `<Protocol / DAO Name>`
> **Engagement Tier:** `<$3,000 PQ Triage Scan | $7,500 Migration Blueprint | $15,000 Full PQ Readiness Audit>`
> **Snapshot Block / Date:** `<Block # / YYYY-MM-DD>`
> **Prepared by:** `klintworthbowthorpe.xyz` (`hello@klintworthbowthorpe.cv`)

---

## 1. Executive Summary

- **Total Contracts Reviewed:** `<N>` (`<X>` immutable, `<Y>` proxy/upgradeable, `<Z>` repointable verifiers)
- **Exposure Breakdown:** `<High / Medium / Low / Informational counts>`
- **Primary Cryptographic Dependencies:** `<ecrecover (0x01) / BN254 (0x06–0x08) / KZG (0x0a) / BLS12-381 (0x0b–0x11) / P-256 (0x100) / modexp (0x05)>`
- **Value & Operational Scope:** `<TVL / annual tx volume / approval exposure>`
- **Headline Recommendation:** `<1–2 sentences summarizing highest-leverage migration move>`

---

## 2. Contract Inventory & Pattern Classification

*(Classified against the `ethereum/pq-chain-analysis` `PQ-1`–`PQ-29` pattern taxonomy.)*

| Contract | Address | Upgradeable | Pattern | Category | Severity | Fix Owner |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `<ContractName>` | `0x...` | `<yes/no/proxy>` | `<PQ-n>` | `<quantum-exposure / classical-exposure / migration-notice>` | `<HIGH/MEDIUM/LOW/INFO>` | `<Timelock / Multisig / Immutable>` |

---

## 3. Finding Details (Repeat per Contract / Mechanism)

### `[F-01]` `<Concise Risk Title>`
- **Contract / Source Ref:** `<0x...>` · `<file.sol:line>`
- **Pattern / Category:** `<PQ-n>` · `<category>`
- **Evidence Snippet:**
  ```solidity
  // Exact verified snippet
  ```
- **Failure Mode:** `<Who signs, what breaks under quantum forgery or EIP-8151 code migration>`
- **Recommended Upgrade Path:** `<ERC-1271 / ERC-7913 fallback / code.length == 0 guard / timelock verifier repoint / new deployment + revocation comms>`

---

## 4. Phased Migration Roadmap

1. **Immediate (0–30 days):** Rotate single-operator keys before any EOA-to-code migration (`PQ-17`); publish approval revocation guidance for immutable `PQ-2` routers; document `permit` fallbacks (`PQ-19`).
2. **Short-Term (30–90 days):** Add `ERC-1271` / `ERC-7913` verification paths for user-facing intents; decouple pairing/BN254 verifiers behind timelocked registry setters (`PQ-7`).
3. **Target State (Hegotá / PQ Account Rollout):** Cut over critical bridges/oracles/committees to PQ signature schemes; run Foundry invariant & fork tests prior to mainnet execution.

---

## 5. Verification Checklist & Settlement Notes

- [ ] Proxy implementation & admin slots re-read on target block
- [ ] All Solidity code refs verified against Etherscan / Sourcify
- [ ] `ERC-1271` signature length limits checked (`PQ-3`, no 65-byte truncation)
- [ ] Gas limits checked against future precompile repricing (`PQ-14`, `PQ-18`)
- [ ] Settlement completed via agreed USDC multisig milestone
