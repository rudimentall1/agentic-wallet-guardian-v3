import unittest

from guardian.config import GuardianConfig
from guardian.core.chains import SUPPORTED_CHAINS
from guardian.decision.engine import DecisionEngine
from guardian.core.intent import ActionIntent
from guardian.core.models import DecisionType


class TestGuardianConfigurationBoundaries(unittest.TestCase):
    def test_agent_key_lookup_does_not_expose_secret_mapping(self):
        config = GuardianConfig(
            api_key=None,
            _agent_api_keys={"agent-a": "agent-secret"},
        )

        self.assertTrue(config.matches_agent_api_key("agent-a", "agent-secret"))
        self.assertFalse(config.matches_agent_api_key("agent-a", "wrong"))
        self.assertFalse(config.matches_agent_api_key("agent-b", "agent-secret"))
        self.assertFalse(hasattr(config, "agent_api_keys"))
        self.assertNotIn("agent-secret", repr(config))

    def test_rpc_endpoint_lookup_is_narrow_and_copy_on_write(self):
        config = GuardianConfig(
            _rpc_urls={"arc": "https://rpc.example/secret-token"},
        )

        self.assertEqual(config.rpc_url_for("arc"), "https://rpc.example/secret-token")
        self.assertIsNone(config.rpc_url_for("base"))
        self.assertFalse(hasattr(config, "rpc_urls"))
        self.assertNotIn("secret-token", repr(config))

        arc_config = config.with_rpc_url("base", "https://base.example/rpc")
        self.assertIsNone(config.rpc_url_for("base"))
        self.assertEqual(arc_config.rpc_url_for("base"), "https://base.example/rpc")
        self.assertEqual(arc_config.rpc_url_for("arc"), config.rpc_url_for("arc"))

    def test_supported_chains_are_owned_by_the_dependency_free_core(self):
        self.assertIn("arc", SUPPORTED_CHAINS)
        self.assertIn("ethereum", SUPPORTED_CHAINS)


class TestDecisionEnginePublicOperations(unittest.TestCase):
    def test_history_snapshot_returns_bounded_results_without_exposing_storage(self):
        engine = DecisionEngine()
        agent_id = "history-boundary-agent"
        intent = ActionIntent(
            agent_id=agent_id,
            wallet="0x1111111111111111111111111111111111111111",
            chain="ethereum",
            action_type="swap",
            to_token="USDC",
            amount=1,
        )
        engine.evaluate(intent)

        snapshot = engine.agent_history(agent_id, limit=1)

        self.assertEqual(snapshot["agent_id"], agent_id)
        self.assertIn("reputation_score", snapshot)
        self.assertEqual(len(snapshot["history"]), 1)
        self.assertFalse(hasattr(engine, "history"))
        self.assertFalse(hasattr(engine, "reputation"))

    def test_transaction_building_uses_a_narrow_engine_operation(self):
        class FakeBuilder:
            def build(self, intent):
                return {"intent_id": intent.intent_id}

        engine = DecisionEngine()
        engine._tx_builder = FakeBuilder()
        intent = ActionIntent(
            agent_id="builder-agent",
            wallet="0x1111111111111111111111111111111111111111",
            chain="ethereum",
            action_type="transfer",
            amount=1,
        )

        self.assertEqual(engine.build_transaction(intent), {"intent_id": intent.intent_id})
        self.assertFalse(hasattr(engine, "tx_builder"))


if __name__ == "__main__":
    unittest.main()
