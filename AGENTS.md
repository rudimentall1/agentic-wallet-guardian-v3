# Agentic Wallet Guardian — Agent Instructions

- Read `README.md`, the policy/authority documentation, and relevant tests before changing wallet, signing, risk, policy, or execution code.
- Preserve the rule that a risk recommendation never becomes signing authority; preserve deterministic policy gates, exact action binding, and fail-closed behavior.
- Treat the advisory structural scan as a review aid, not a security audit. It checks Python only; Solidity and other unsupported languages are not covered.
- Investigate findings at module and ownership boundaries. Do not mechanically reorganize working risk or authorization code just to lower diagnostic counts.
- Do not add blanket allowlists or use `--update-allow` without a narrowly reviewed and documented exception.
