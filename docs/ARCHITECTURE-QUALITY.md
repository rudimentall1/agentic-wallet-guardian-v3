# Architecture Quality Audit

**Status:** advisory pilot enabled for pushes to `main`, pull requests targeting `main`, and manual dispatch.  
**Workflow:** `.github/workflows/architecture-audit.yml`  
**Scope:** Python source projects.

## Toolchain

- `deslop-please` pinned to commit `cfabfb9ee417e150d5342e8ef0d6a0fe725cc9a0`;
- Rust `1.99.0` to build the CLI;
- `@sourcegraph/scip-python@0.6.8` to create the SCIP index.

These tools run only on ephemeral GitHub Actions runners. They are not added to application/runtime dependencies or lockfiles. The scanner reads source and writes indexes to its user cache; it does not rewrite project files.

## Diagnostics

The scanner reports module cycles, tangled dependency groups, object-field leaks, shallow module interfaces, wide directories, and long files. A diagnostic is a structural signal, not proof of a defect. Review the real dependency and ownership boundaries before changing code.

## Execution and reporting

The workflow uploads JSON diagnostics and indexer stderr as a 14-day Actions artifact.

- Exit `0`: no architectural findings.
- Exit `1`: findings were reported.
- Exit `2`: the scan could not complete because of a tool, indexer, or configuration error.

The scan step is advisory and does not block existing application CI. Installation/setup failures still fail this separate workflow. The step summary distinguishes findings from execution errors; an execution error must never be treated as a clean scan.

No allowlist is configured, and the workflow never runs `--update-allow`.

## Local execution

On Ubuntu 24.04 with Rust 1.99.0 and Node.js 22:

```bash
cargo install --git https://github.com/Bor4brn/deslop-please --rev cfabfb9ee417e150d5342e8ef0d6a0fe725cc9a0 --locked deslop-please
npm install --global --no-audit --no-fund @sourcegraph/scip-python@0.6.8
deslop-please --language python --json
```

Indexes are cached outside the repository. No source changes are made by the tool.

## Coverage limits

- Only Python code is scanned. Solidity/on-chain code, ABI semantics, wallet signing, and live chain behavior are not analyzed.

This is not a security audit. It does not check authorization correctness, cryptography, dependency CVEs, secrets, or runtime behavior. It does not replace the repository's existing tests, threat-model review, dependency review, or live evidence requirements.

## Initial scan baseline — 2026-11-28

The first completed scan is [Architecture Audit run #46113421905](https://github.com/rudimentall1/agentic-wallet-guardian-v3/actions/runs/46113421905) against source head `8d138e3f55683aef90392c011fd1c402a23a1a15`. The analyzer returned exit code `1` with **12 diagnostics** (1 module-cycle, 10 field-leak, 1 wide-directory). This is a review baseline, not a list of confirmed defects.

- `GuardianConfig.agent_api_keys` and `rpc_urls`;
- `EvaluationContext.intent` and `signals`;
- `ActionIntent.metadata`;
- `DecisionEngine` provider/history/policy dependencies.
There is one cycle in `agentic-wallet-guardian-mcp::guardian`; inspect its import direction before changing it. The `tests/` directory is wide (30 entries).

The JSON report and indexer stderr are available in [artifact 15250772415](https://github.com/rudimentall1/agentic-wallet-guardian-v3/actions/runs/46113421905/artifacts/15250772415), retained for 14 days. No application source was changed and no diagnostic was suppressed. Keep this as a dated snapshot rather than a claim about later commits.

## Architecture-boundary remediation — PR #4 (2026-11-28)

Draft PR [#4](https://github.com/rudimentall1/agentic-wallet-guardian-v3/pull/4) addresses the security-sensitive part of the baseline.

### Implemented changes

- Moved `SUPPORTED_CHAINS` to `guardian.core.chains`; `guardian.decision.rules` imports it from the dependency-free core module. `GuardianConfig` no longer imports the decision package while being constructed.
- Changed `GuardianConfig.agent_api_keys` and `rpc_urls` to private, non-repr fields. `matches_agent_api_key()`, `rpc_url_for()`, and copy-on-write `with_rpc_url()` expose only the required operations. API security no longer reads the key dictionary.
- Marked master API key, agent-key mapping, RPC mapping, GoPlus key and Postgres DSN as excluded from the dataclass repr.
- RPC providers accept a narrow `rpc_url_for(chain)` resolver. Their previous `rpc_urls=`` constructor argument remains supported for direct callers/tests, but the provider keeps a private copy and never exposes the endpoint map as a public attribute.
- Moved Arc integration from direct `DecisionEngine.tx_builder` / `decimals_provider` access to `build_transaction()` and `rpc_url_for()`.
- Added `DecisionEngine.agent_history()` for bounded history/reputation output. API and MCP handlers no longer reach into the engine's history/reputation collaborators.
- DecisionEngine collaborators for history, reputation, policy, transaction builder and decimals provider are private. The engine exposes narrow operations for history, transaction building, RPC and token-decimals lookup.
- OAA examples now inject the exact `PolicyEngine` instance they use into both the decision engine and attestation call. This preserves the attested effective-policy fingerprint without exposing the engine's policy collaborator.

### Diagnostics intentionally not treated as defects

`EvaluationContext.intent`, `EvaluationContext.signals`, and `ActionIntent.metadata` are data carried across policy and reasoning boundaries. They are intentionally observable input/output structures, not hidden secrets or service collaborators. They should remain explicit until a concrete immutability or mutation hazard is demonstrated. The wide `tests/` directory is organizational, not a runtime dependency defect.

### Verification

- RED was confirmed by [CI #46120586780](https://github.com/rudimentall1/agentic-wallet-guardian-v3/actions/runs/46120586780): the new tests failed on the missing `guardian.core.chains` module before implementation.
- The latest full test run [CI #46121656699](https://github.com/rudimentall1/agentic-wallet-guardian-v3/actions/runs/46121656699) passed on Python 3.11 and 3.12: **269 passed, 8 skipped, 7 warnings** on each version. The `py_compile` sweep for `guardian/` and `api/` completed successfully.
- The architecture audit workflow is now configured to run for PRs targeting both `main` and the audit baseline branch `chore/deslop-please-architecture-audit`. A fresh scan for PR #4 is pending; do not claim that the module cycle is removed until the analyzer report confirms it.

### Final architecture scan — PR #4 HEAD `9bbeb765` (2026-11-28)

Architecture Audit [run #46121749996](https://github.com/rudimentall1/agentic-wallet-guardian-v3/actions/runs/46121749996) completed successfully as a workflow. The analyzer returned exit code **1** because it reported four advisory findings; importantly, **no `module-cycle` finding remains**.

Remaining diagnostics:
- `field-leak`: `EvaluationContext.intent` (one external use);
- `field-leak`: `EvaluationContext.signals` (three external uses);
- `field-leak`: `ActionIntent.metadata` (13 external uses in four modules);
- `wide-directory`: `tests/` (31 entries).

The three field diagnostics are public data-carrier contracts: the context carries the intent and derived signals, while ActionIntent metadata is an explicit action payload shared across decision/provider/adapter layers. They are not secret configuration or hidden service collaborators. Making them private solely to suppress the diagnostic would obscure the API and spread accessor boilerplate without strengthening the trust boundary. The tests directory warning is organizational. Neither is treated as an unresolved cycle or security defect.

The exact same HEAD passed [CI #46121750018](https://github.com/rudimentall1/agentic-wallet-guardian-v3/actions/runs/46121750018):
- Python 3.11: **269 passed, 8 skipped, 7 warnings**;
- Python 3.12: **269 passed, 8 skipped, 7 warnings**;
- `py_compile` sweep of `guardian/` and `api/`: passed.

This verifies the package-cycle fix and encapsulation work at the current PR head. No live wallet signing or on-chain transaction was performed by this CI.
