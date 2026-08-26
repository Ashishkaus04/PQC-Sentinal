# PQC Sentinel

Autonomous agentic system that finds quantum-vulnerable cryptography in real
codebases, generates verified post-quantum migration patches, and opens
pull requests — see `PQC_Sentinel_Proposal.docx` for the full project
proposal and `docs/semester-plan.md` for the week-by-week plan.

## Current status: Phase 1 — Analysis Engine (Person A's workstream)

Working today:
- `analysis_engine/crypto_registry.py` — data table of classical-crypto APIs
  across `cryptography`, PyCryptodome, `rsa`, and `ecdsa` libraries.
- `analysis_engine/crypto_scanner.py` — AST-based scanner with import
  resolution and simple forward data-flow (finds key generation, then tracks
  what operations are later performed on that key within the same function).
- `analysis_engine/cli.py` — run it: `python -m analysis_engine.cli scan <path>`
- `tests/` — pytest suite + two realistic vulnerable fixture files covering
  four different crypto libraries.

**Known limitations are documented, not hidden — see `docs/LIMITATIONS.md`.**
The most important one: the harvest-now-decrypt-later "lifetime" scoring is
currently a filename-based heuristic, and there's a test that proves it gets
it wrong on purpose, so the fix has a concrete regression target already.

## Quickstart

```bash
pip install -r requirements.txt

# Scan the bundled example vulnerable files:
python -m analysis_engine.cli scan tests/fixtures/

# Scan any real repo you've cloned locally:
python -m analysis_engine.cli scan /path/to/some/repo --json inventory.json

# Run the test suite:
pytest tests/ -v
```

## Repo layout

```
analysis_engine/    Person A — crypto detection + risk scoring (Phase 1 focus)
patch_agent/        Person B — LLM patch-generation agent (Phase 2 focus)
verification/       Person C — differential testing + formal verification (Phase 2-3 focus)
delivery/           PR automation (Phase 3 focus)
tests/               Shared test suite + fixtures
docs/                Limitations, design notes, semester plan
```

## Next concrete steps (Phase 1, Weeks 3–5 of the semester plan)

- [ ] Fix the filename-based lifetime heuristic — replace with real
      data-flow lifetime classification (Person A)
- [ ] Add inter-procedural taint tracking across function boundaries (Person A)
- [ ] Stand up `patch_agent/` scaffolding: sandboxed Docker exec + a first
      generate→compile→fix loop against a single toy function (Person B)
- [ ] Stand up `verification/` skeleton: define the differential-testing
      "equivalence oracle" for a toy RSA→ML-KEM swap (Person C)
- [ ] Run the scanner against 2–3 real cloned OSS repos and eyeball the
      output for false positives/negatives before trusting the numbers
