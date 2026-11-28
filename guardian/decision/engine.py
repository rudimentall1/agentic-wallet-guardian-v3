"""Guardian Decision Engine.

The single entry point of the v3 architecture:

    decision = DecisionEngine().evaluate(intent)

Pipeline:

    Intent
      -> Hard Rules              (can force BLOCK immediately)
      -> Collect Signals          (wallet / token / contract / simulation / threat intel)
      -> Policy Check              (spending caps, reputation gates, action-type rules)
      -> Risk Fusion                (signals -> single 0-100 score)
      -> Reputation Adjustment       (trusted agents get a discount, unknowns a penalty)
      -> Decision + Explanation       (ALLOW / WARN / BLOCK, with reasons)
      -> Record to Memory              (feeds future reputation lookups)
"""
from __future__ import annotations

from typing import List, Optional

from dataclasses import replace as dataclasses_replace

from guardian.config import GuardianConfig, get_config
from guardian.core.context import EvaluationContext
from guardian.core.intent import ActionIntent
from guardian.core.models import Decision, DecisionType, PolicyViolation
from guardian.core.validation import looks_like_address
from guardian.decision.intent_verification import verify_intent_matches_simulation
from guardian.decision.rules import evaluate_hard_rules
from guardian.decision.scoring import RiskFusionEngine
from guardian.intelligence.anomaly.analyzer import AnomalyAnalyzer
from guardian.intelligence.contract.analyzer import ContractAnalyzer, build_contract_provider
from guardian.intelligence.simulation.engine import SimulationEngine, build_simulation_provider
from guardian.intelligence.simulation.tx_builder import TransactionBuilder, build_transaction_builder
from guardian.intelligence.threat.blocklist import AddressList
from guardian.intelligence.threat.intelligence import ThreatIntelligence
from guardian.intelligence.token.analyzer import TokenAnalyzer, build_token_provider
from guardian.intelligence.token.decimals import (
    NullTokenDecimalsProvider,
    TokenDecimalsProvider,
    build_token_decimals_provider,
)
from guardian.intelligence.wallet.analyzer import WalletAnalyzer, build_wallet_provider
from guardian.memory.history import DecisionHistory
from guardian.memory.storage import InMemoryStorage, MemoryBackend
from guardian.policy.capabilities import CapabilityRegistry, evaluate_capability
from guardian.policy.engine import PolicyEngine
from guardian.reasoning.confidence import compute_confidence
from guardian.reasoning.explanation import build_explanation
from guardian.reputation.agent import AgentReputation


def build_storage_backend(config: GuardianConfig) -> MemoryBackend:
    if config.storage_backend == "sqlite":
        from guardian.memory.sqlite_storage import SQLiteStorage

        return SQLiteStorage(config.sqlite_path)
    if config.storage_backend == "postgres":
        from guardian.memory.postgres_storage import PostgresStorage

        if not config.postgres_dsn:
            raise ValueError(
                "GUARDIAN_STORAGE_BACKEND=postgres requires GUARDIAN_POSTGRES_DSN "
                "to be set - refusing to guess a connection string."
            )
        return PostgresStorage(config.postgres_dsn)
    return InMemoryStorage()

# Thresholds for translating a fused risk score into a decision, once no
# hard rule / BLOCK-severity policy violation has already forced BLOCK.
BLOCK_THRESHOLD = 80.0
WARN_THRESHOLD = 40.0


class DecisionEngine:
    def __init__(
        self,
        policy_engine: Optional[PolicyEngine] = None,
        history: Optional[DecisionHistory] = None,
        config: Optional[GuardianConfig] = None,
        wallet_analyzer: Optional[WalletAnalyzer] = None,
        token_analyzer: Optional[TokenAnalyzer] = None,
        contract_analyzer: Optional[ContractAnalyzer] = None,
        simulation_engine: Optional[SimulationEngine] = None,
        anomaly_analyzer: Optional[AnomalyAnalyzer] = None,
        capability_registry: Optional[CapabilityRegistry] = None,
        decimals_provider: Optional[TokenDecimalsProvider] = None,
        transaction_builder: Optional[TransactionBuilder] = None,
    ):
        config = config if config is not None else get_config()
        self._config = config
        self.wallet_analyzer = wallet_analyzer or WalletAnalyzer(build_wallet_provider(config))
        self.token_analyzer = token_analyzer or TokenAnalyzer(build_token_provider(config))
        self.contract_analyzer = contract_analyzer or ContractAnalyzer(
            build_contract_provider(config),
            known_safe=AddressList(config.verified_contracts_path),
            known_malicious=AddressList(config.malicious_contracts_path),
        )
        self.simulation_engine = simulation_engine or SimulationEngine(build_simulation_provider(config))
        # Built before tx_builder so tx_builder can share its cache (see
        # RpcTransactionBuilder's decimals_provider parameter) instead of
        # doing its own independent, uncached decimals() lookups for the
        # same token this engine may also look up during intent
        # verification below.
        self._decimals_provider = decimals_provider if decimals_provider is not None else build_token_decimals_provider(config)
        # Only share a *real* decimals provider with tx_builder - passing
        # the NullTokenDecimalsProvider default here would make
        # RpcTransactionBuilder ask it (always None) instead of falling
        # back to its own, independent eth_call-based lookup, which is
        # still correct - just not deduped through a shared cache. That
        # fallback is exactly what activates when GUARDIAN_DECIMALS_PROVIDER
        # is left at its "null" default but GUARDIAN_TX_BUILDER=rpc is
        # configured (a real tx builder with no separate decimals feature
        # opted into yet) - a real Guardian deployment already running
        # before this feature existed.
        shared_decimals_provider = (
            self._decimals_provider if not isinstance(self._decimals_provider, NullTokenDecimalsProvider) else None
        )
        self._tx_builder = transaction_builder if transaction_builder is not None else build_transaction_builder(config, decimals_provider=shared_decimals_provider)
        self.threat_intel = ThreatIntelligence(AddressList(config.sanctioned_addresses_path))
        self.risk_fusion = RiskFusionEngine()
        self._policy_engine = policy_engine if policy_engine is not None else PolicyEngine()
        self._history = history if history is not None else DecisionHistory(build_storage_backend(config))
        self._reputation = AgentReputation(self._history)
        self.anomaly_analyzer = anomaly_analyzer or AnomalyAnalyzer()
        # None (default) means the capability-grant feature is entirely
        # off - evaluate_capability() itself already treats an
        # ungranted agent as unaffected, but keeping the registry
        # optional here too means a deployment that never calls
        # grant_capability() pays zero cost and sees zero behavior
        # change, matching every other opt-in collaborator above.
        self.capability_registry = capability_registry

    def agent_history(self, agent_id: str, limit: int = 100) -> dict:
        """Return a bounded public history snapshot without exposing storage collaborators."""
        bounded_limit = max(1, min(int(limit), 500))
        records = self._history.get(agent_id, limit=bounded_limit)
        return {
            "agent_id": agent_id,
            "reputation_score": self._reputation.score_for(agent_id),
            "history": [
                {
                    "intent_id": record.intent_id,
                    "decision": record.decision.value,
                    "risk_score": record.risk_score,
                    "created_at": record.created_at,
                }
                for record in records
            ],
        }

    def build_transaction(self, intent: ActionIntent):
        """Build a transaction through the configured adapter without exposing it."""
        return self._tx_builder.build(intent)

    def token_decimals_for(self, token_address: str, chain: str) -> Optional[int]:
        """Resolve token decimals through the configured provider."""
        return self._decimals_provider.get_decimals(token_address, chain)

    def rpc_url_for(self, chain: str) -> Optional[str]:
        """Resolve the configured endpoint for one chain."""
        return self._config.rpc_url_for(chain)

    def evaluate(self, intent: ActionIntent) -> Decision:
        # 1. Hard rules can short-circuit straight to BLOCK before we spend
        #    any effort gathering signals.
        hard_violations = evaluate_hard_rules(intent)
        if any(v.severity == "BLOCK" for v in hard_violations):
            return self._finalize(intent, DecisionType.BLOCK, 100.0, [], hard_violations)

        # 2. Build context — reputation/history first, since policy checks need it.
        ctx = EvaluationContext(
            intent=intent,
            agent_reputation_score=self._reputation.score_for(intent.agent_id),
            agent_history_size=self._reputation.history_size(intent.agent_id),
        )

        # 3. Collect signals from every intelligence source.
        for s in self.wallet_analyzer.analyze(intent.wallet, intent.chain):
            ctx.add_signal(s)
        for s in self.token_analyzer.analyze(intent.to_token or intent.from_token, intent.chain):
            ctx.add_signal(s)
        for s in self.contract_analyzer.analyze(intent.target, intent.chain):
            ctx.add_signal(s)

        # If the caller didn't already supply real calldata, try building it
        # for the simple cases (transfer/approve) where that's unambiguous -
        # see tx_builder.py for exactly what this does and doesn't cover.
        # Never mutates the caller's own intent object.
        sim_intent = intent
        if "data" not in intent.metadata:
            built = self._tx_builder.build(intent)
            if built is not None:
                sim_intent = dataclasses_replace(
                    intent,
                    target=built.to or intent.target,
                    metadata={**intent.metadata, "data": built.data, "value": built.value},
                )
        # Simulation runs once here; signals feed risk fusion below, and
        # the raw result feeds intent verification right after (calling
        # the provider twice would double real RPC eth_call cost for no
        # reason).
        sim_signals, sim_result = self.simulation_engine.simulate_with_result(sim_intent)
        for s in sim_signals:
            ctx.add_signal(s)
        for s in self.threat_intel.check(intent.wallet, intent.target):
            ctx.add_signal(s)

        # Intent verification: does the declared amount actually match
        # what the simulated calldata does? Currently only meaningful for
        # `approve` (see intent_verification.py). token_decimals comes
        # from self._decimals_provider - NullTokenDecimalsProvider by
        # default (always None, same "cannot verify" WARN as before this
        # existed), or a real eth_call-backed lookup with
        # GUARDIAN_DECIMALS_PROVIDER=rpc configured. Only ever looked up
        # for `approve` (the only action type this check does anything
        # for) and only when from_token is a real address rather than a
        # bare symbol like "USDC" - see ActionIntent.from_token's
        # docstring for why that's the right field.
        token_decimals = None
        if intent.action_type == "approve" and looks_like_address(intent.from_token):
            token_decimals = self._decimals_provider.get_decimals(intent.from_token, intent.chain)
        intent_verification_violations = verify_intent_matches_simulation(
            intent, sim_result, token_decimals=token_decimals,
        )

        capability_violations: List[PolicyViolation] = []
        if self.capability_registry is not None:
            capability_violations = evaluate_capability(intent, self.capability_registry)

        # Anomaly detection compares this intent against the agent's own
        # past — must run against history *before* this decision is
        # recorded, which is naturally the case here (recording happens
        # in _finalize, after this).
        for s in self.anomaly_analyzer.analyze(intent, self._history.get(intent.agent_id)):
            ctx.add_signal(s)

        # 4. Policy evaluation — business rules independent of statistical risk.
        policy_violations: List[PolicyViolation] = (
            hard_violations
            + self._policy_engine.evaluate(ctx)
            + intent_verification_violations
            + capability_violations
        )
        if any(v.severity == "BLOCK" for v in policy_violations):
            return self._finalize(intent, DecisionType.BLOCK, 100.0, ctx.signals, policy_violations)

        # 5. Risk fusion — signals become one 0-100 score.
        risk_score = self.risk_fusion.fuse(ctx.signals)

        # 6. Reputation adjustment: trusted agents get a modest discount,
        #    low-reputation/unknown agents get a modest penalty.
        rep_adjustment = (50.0 - ctx.agent_reputation_score) * 0.15
        risk_score = max(0.0, min(100.0, risk_score + rep_adjustment))

        # 7. Translate the score (+ any WARN-severity policy hit) into a decision.
        has_warn_violation = any(v.severity == "WARN" for v in policy_violations)
        if risk_score >= BLOCK_THRESHOLD:
            decision_type = DecisionType.BLOCK
        elif risk_score >= WARN_THRESHOLD or has_warn_violation:
            decision_type = DecisionType.WARN
        else:
            decision_type = DecisionType.ALLOW

        return self._finalize(intent, decision_type, risk_score, ctx.signals, policy_violations)

    def _finalize(self, intent, decision_type, risk_score, signals, violations) -> Decision:
        explanation = build_explanation(signals, violations)
        confidence = compute_confidence(signals)
        decision = Decision(
            decision=decision_type,
            risk_score=risk_score,
            risk_level=self.risk_fusion.to_risk_level(risk_score),
            confidence=confidence,
            explanation=explanation,
            signals=signals,
            policy_violations=violations,
            agent_id=intent.agent_id,
            intent_id=intent.intent_id,
        )
        self._history.record(intent.agent_id, decision, intent)
        return decision
