# PQC Migration Agent — Semester Project Plan

**Goal:** An agentic system that scans real open-source repositories for quantum-vulnerable cryptography, generates verified hybrid post-quantum (ML-KEM/ML-DSA) patches, proves correctness via differential testing, and opens real pull requests — fixing the software supply chain at the source rather than just auditing it.

**Team size:** 3 · **Duration:** Full semester (16 weeks)

---

## 1. Why this is defensible

Commercial PQC platforms (QuantaSyte, Cybernonics, Interlynk, QuSecure) all stop at **discover → score → report**. None of them:
- Generate a working, compiling, verified patch
- Handle the fact that ML-KEM/ML-DSA keys and signatures are much larger than RSA/ECC, which breaks buffer sizes and protocol framing
- Target upstream open-source libraries (fixing once at the source, not once per company forever)
- Build in crypto-agility so the *next* algorithm transition isn't another multi-year project

That gap — patch generation, size-safety handling, differential verification, and a crypto-agility abstraction layer — is the technical core of this project.

---

## 2. Team Workstreams

| Person | Workstream | Owns |
|---|---|---|
| **A** | Analysis Engine | AST/data-flow crypto call-graph extraction, harvest-now-decrypt-later risk scoring |
| **B** | Patch Generation Agent | LLM agent loop: generate → compile → catch errors → regenerate; buffer/protocol-size correctness |
| **C** | Verification & Delivery | Differential testing harness, semantic-equivalence checks, PR automation |

All three converge weekly on the shared pipeline — this isn't three separate projects, it's one pipeline with three deep components.

---

## 3. Tech Stack

- **Target languages:** Python (primary) + C (stretch) — large real-world classical-crypto surface area, findable via GitHub code search
- **Static/AST analysis:** Python `ast` module, `tree-sitter`, `libclang` (for C)
- **PQC implementation:** `liboqs` / `oqs-python` (real ML-KEM, ML-DSA bindings — don't reimplement PQC math yourselves)
- **Patch generation agent:** Claude (or comparable LLM) with tool use, sandboxed execution via Docker
- **Differential testing:** custom I/O equivalence harness + `Hypothesis` (property-based testing) for Python targets
- **Sandbox/CI:** Docker containers for safe compile/run of untrusted generated patches
- **PR automation:** GitHub API / `PyGithub`
- **Demo dashboard:** lightweight React frontend showing each pipeline stage live (scan → score → patch → verify → PR)

---

## 4. Week-by-Week Plan

### Phase 0 — Setup & Scoping (Weeks 1–2)
- Shortlist 15–20 real small/medium OSS repos with known RSA/ECDSA/DSA usage (GitHub code search)
- Set up `liboqs`/`oqs-python`, Docker sandbox, AST tooling
- Literature pass: NIST ML-KEM/ML-DSA specs, harvest-now-decrypt-later threat model, differential testing approaches
- **Deliverable:** proposal doc, repo shortlist, architecture diagram v1

### Phase 1 — Foundations (Weeks 3–5)
- **A:** AST parser + crypto call-graph extractor (find every RSA/ECDSA key-gen, encrypt/decrypt/sign/verify call)
- **B:** Agent scaffolding — tool-use framework, sandboxed compile/execute loop
- **C:** Differential testing harness skeleton; define the "equivalence oracle" (what counts as behaviorally identical)
- **Milestone:** engine scans a real repo and outputs a structured, scored crypto inventory

### Phase 2 — Risk Scoring + First Patch (Weeks 6–8)
- **A:** Data-flow tracing to classify data sensitivity/lifetime → harvest-now-decrypt-later priority score
- **B:** First working generate→compile→fix loop on a single-function toy case (RSA → ML-KEM swap)
- **C:** I/O equivalence tests for the toy case
- **🎯 Mid-semester review milestone:** live scan + score on 2–3 real repos, one working end-to-end toy patch

### Phase 3 — Scaling to Real Repos (Weeks 9–11)
- **B:** Handle ML-KEM/ML-DSA size differences — buffer resizing, protocol framing, handshake fragmentation
- **A:** Extend to indirect/config-driven crypto call patterns
- **C:** Extend differential testing to protocol-level behavior, not just function I/O
- **Milestone:** full pipeline runs end-to-end on 3–5 real repos, generates draft PRs

### Phase 4 — Crypto-Agility Layer (Weeks 12–13)
- Team: refactor generated patches behind an algorithm-agnostic interface so a *future* algorithm swap is a config change, not a re-migration
- Validate against 2 additional repos
- **Milestone:** demonstrate swapping the underlying PQC algorithm via config, no code changes

### Phase 5 — Benchmarking & Writeup (Weeks 14–15)
- Run full pipeline across all 15–20 target repos; collect metrics
- Write IEEE-format report + GitHub README
- Polish generated PRs: rationale, security checklist, test evidence attached

### Phase 6 — Final Demo (Week 16)
- Live: run the full pipeline on a repo, on stage, start to finish
- Submit report, deck, and (stretch) any upstream PRs actually opened

---

## 5. Success Metrics

- **Detection:** precision/recall of crypto call-site identification vs. a manually labeled ground-truth set
- **Generation:** % of generated patches that compile on first pass vs. after N feedback iterations
- **Correctness:** % of patches passing differential equivalence tests
- **Impact:** estimated engineer-hours saved vs. manual migration, per repo
- **Stretch:** number of real upstream PRs opened (even one *considered* by a maintainer is strong portfolio material)

---

## 6. Risk & Fallback Plan

| Risk | Fallback |
|---|---|
| LLM patch generation unreliable on complex C code | Keep C as detection-only (stretch goal); full pipeline stays Python-first |
| Protocol-level differential testing too complex | Fall back to function-level I/O equivalence only |
| Can't get real PRs merged upstream | Draft PRs + local verification is still a complete, demoable result |

Always keep one "core happy path" (one repo, fully working end-to-end) demoable, even if edge cases across the full repo set aren't solved.

---

## 7. Demo Day Script

1. Pick a real, moderately popular OSS repo live (not pre-rehearsed)
2. Run: scan → crypto inventory + risk scores appear
3. Run: patch generation agent works through the generate→compile→fix loop live
4. Run: differential test suite passes, side-by-side output shown
5. Show: draft PR with rationale, test evidence, and security checklist auto-generated
6. Close with the benchmark numbers across your full repo set
