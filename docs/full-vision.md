# PQC Sentinel — Full Vision Architecture

*An adversarially-hardened, formally-verified, self-deploying agent system that migrates the open-source software supply chain to post-quantum cryptography — and keeps it that way.*

---

## Ambition statement

Not a script you run once on a few repos. A living system: it finds quantum-vulnerable crypto anywhere in the OSS ecosystem, migrates it, *proves* the migration is correct (mathematically, not just empirically), red-teams its own output before shipping it, watches for regressions forever after, and produces genuine research artifacts (a benchmark dataset, a calibration study, a risk model) along the way. Built right, individual layers of this are publishable on their own.

---

## Layer 0 — Core Pipeline (the foundation, unchanged)
Crypto call-graph extraction (AST + data-flow) → harvest-now-decrypt-later risk scoring → LLM patch generation with compile-feedback loop → differential testing → PR automation.
*This layer alone is a complete, demoable project. Everything below is additive.*

## Layer 1 — Adversarial Hardening
Two agents, not one: a **generator** proposes the migration; a **red-team critic** actively tries to break it — malformed inputs, boundary buffer sizes, timing leaks, protocol downgrade attacks. Generator only ships when the critic can't break it. Directly extends the AdversarialShield lineage — adversarial robustness generalized from classifiers to generated code. This is the single highest-novelty layer in the whole system.

## Layer 2 — Formal Guarantees
- **SMT equivalence checking (Z3)** on crypto-critical code paths — prove input/output equivalence, not just test it.
- **Protocol verification (Tamarin / ProVerif)** for handshake-level migrations — formally prove secrecy and authentication survive the migration under a Dolev-Yao adversary model.
- **Constant-time validation (dudect-style statistical timing analysis)**, with an optional real-hardware track (oscilloscope power-trace analysis) to catch side-channel leakage naive PQC implementations are notorious for.

This layer is what turns "we tested it and it seemed fine" into "we mathematically proved the security property holds" — categorically different rigor.

## Layer 3 — Living Infrastructure
Package as a GitHub App / CI bot, not a one-shot tool. It watches new commits via the GitHub Events API, catches regressions back to classical-only crypto before merge, and queues new migrations as new vulnerable code appears. Changes the pitch from "a tool we ran" to "infrastructure we could deploy today."

## Layer 4 — Multi-Language, Multi-Domain Expansion
Beyond Python/C: Go, Rust, Java, JavaScript/Node — and **Solidity/smart contracts**, where classical ECDSA-based wallet addresses are one of the single highest-value harvest-now-decrypt-later targets in existence (stolen funds, not just stolen secrets).

## Layer 5 — Quantitative Risk & Prioritization Model
Move beyond binary "vulnerable/not vulnerable." Build a real prioritization model combining: data sensitivity, legally-mandated retention windows (GDPR/HIPAA-style), and public quantum-computing progress estimates as a threat-timeline input. This is a genuine quantitative contribution you could write up on its own — a defensible, data-driven "what to migrate first, and why" model, instead of a gut-feel severity label.

## Layer 6 — Privacy-Preserving Verification (ZK)
For teams who can't hand proprietary source to a third-party auditor: generate a zero-knowledge proof that the migration preserves behavior *without revealing the original code*. Nobody is currently combining ZK proofs with automated crypto migration — genuinely novel, and it makes real use of your earlier ZK interest instead of it being a dead end.

## Layer 7 — Beyond PQC: Homomorphic Encryption Hybrid
For the longest-horizon data (medical records, government archives) that need to remain both quantum-safe *and* usable without decryption, explore layering FHE for compute-on-encrypted-data alongside the PQC transport/signature migration. Very few people are thinking about "quantum-safe AND privacy-preserving computation" together — this is frontier territory.

## Layer 8 — Sustainability Analysis
ML-KEM/ML-DSA operations cost more compute than classical crypto. Quantify the actual energy/carbon cost of migrating at scale, and have the agent select efficient parameter sets accordingly. A systems/sustainability angle almost nobody else building "AI agent" projects will have thought about.

## Layer 9 — Trust Calibration Study
Confidence-aware auto-merge: the agent ships high-confidence, low-risk patches automatically and escalates ambiguous/high-risk ones to human review with a rich explanation. The research question underneath: **does the model actually know when it's wrong?** LLM calibration for code generation specifically is understudied — this is a legitimate empirical contribution, not just a UX feature.

## Layer 10 — Community Contribution
Package your evaluation repo set + ground-truth labels as an open benchmark — a "PQC-Migration-Bench" — since you're building the ground truth anyway for evaluation. This is exactly how strong student projects create lasting impact beyond the grade: something the community can cite and build on.

---

## Suggested execution philosophy (given unlimited time)

Build Layer 0 first and get it rock solid — everything else is dead weight without a working core. After that, layers don't have to be sequential — 1, 2, and 3 form your "rigor + deployability" core; 4–10 are genuinely parallel research tracks a subset of the team can pursue independently once the core pipeline is stable, each capable of becoming its own paper section or appendix.

## Naming
"PQC Sentinel" fits the always-watching, self-defending framing — worth using consistently across the report, repo, and demo for a more product-grade feel than "our BTech project."
