# Known Limitations (MVP — Phase 1)

This is intentionally the *simplest thing that actually works end-to-end*,
not the finished analysis engine. Documenting the gaps honestly now so
they become the backlog, not surprises later.

## 1. Lifetime heuristic is keyword-based, not data-flow-based
`crypto_registry.LIFETIME_HINTS` bumps severity based on words (`archive`,
`session`, etc.) found in the *enclosing function's name* (falling back to
the filename only for module-level crypto calls with no enclosing
function) — see `CryptoFlowScanner._current_scope_name` in
`crypto_scanner.py`. This fixed the earlier whole-file bug where a
short-lived session-key function inside a file named `archive_signer.py`
was scored as if it were long-lived purely because of the filename
(`test_lifetime_heuristic_is_scoped_per_function_not_whole_file` in the
test suite covers this). It is still a keyword heuristic, though: a
function named e.g. `helper` that handles archived data gives no signal,
and a function whose *name* mentions "session" but which actually
persists its key material would still be mis-scored.

**Fix (Phase 2, per the proposal's Objective 1 / semester plan Weeks 6–8):**
real data-flow tracing of how long the underlying plaintext/key material
needs to stay confidential, not a name-based guess.

## 2. Single-function-scope taint tracking
Taint (which variables hold key material) resets at each function boundary.
A key generated in one function and passed into another as an argument, or
stored as a class/instance attribute, is currently invisible to the scanner.

**Fix (Phase 3):** inter-procedural data-flow analysis, or at minimum
tracking `self.foo = risky_key` assignments and constructor parameters.

## 3. No alias/container tracking
`keys = [rsa.generate_private_key(...)]` or `d["key"] = rsa.generate_private_key(...)`
are invisible — only direct `var = call(...)` assignment is tracked.

## 4. Python only
C, Go, Java, JS, Solidity (Layer 4 in the proposal) are not started yet.
The registry/scanner split (`crypto_registry.py` vs `crypto_scanner.py`) was
deliberately kept separate so that a C-specific scanner can reuse the same
`Finding`/`ScanResult` data model later.

## 5. No indirect/config-driven crypto selection
If a codebase picks the algorithm via a config value or a factory pattern
rather than a direct call to a known API, this scanner won't see it.
Deferred to the "extend to indirect/config-driven crypto call patterns"
task in Phase 3 of the semester plan.

## Not a limitation, a deliberate choice
We are **not** implementing any cryptography ourselves — key generation,
signing, encryption are all delegated to real, audited libraries
(`cryptography`, PyCryptodome, `liboqs`/`oqs-python` for the PQC side once
Person B's patch-generation agent starts). Rolling your own crypto, even for
a detector, is exactly the kind of mistake this project exists to catch.
