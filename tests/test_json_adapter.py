import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sentinel_guard.json_adapter import evaluate_policy_request, evaluate_request

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PYTHON = PROJECT_ROOT / ".venv" / "bin" / "python"
DEMO_POLICY_PATH = PROJECT_ROOT / "examples" / "test_policy.json"
POLICY_ENV_VAR = "SENTINEL_GUARD_POLICY_FILE"


def make_request(**updates):
    transaction = {
        "recipient": "alice.near",
        "amount_yocto": "1000000000000000000000000",
        "previous_interactions": 3,
        "account_age_days": 365,
    }
    intent = {
        "action": "transfer",
        "resource": "alice.near",
        "transaction": transaction,
    }
    request = {"request_id": "test-1", "intent": intent}
    for key, value in updates.items():
        request[key] = value
    return request


class JsonAdapterTests(unittest.TestCase):
    def evaluate(self, request, policy_path=DEMO_POLICY_PATH):
        return evaluate_request(request, policy_path)

    def evaluate_policy_only(self, request, policy_path=DEMO_POLICY_PATH):
        return evaluate_policy_request(request, policy_path)

    @staticmethod
    def write_policy(path, recipients):
        path.write_text(
            json.dumps({
                "version": 1,
                "default": "deny",
                "allowed_recipients": recipients,
                "max_amount_yocto": "20000000000000000000000000",
            }),
            encoding="utf-8",
        )

    def test_valid_transfer_returns_completed_allow_bound_to_request_and_intent(self):
        request = make_request()

        response = self.evaluate(request)

        canonical = json.dumps(
            request["intent"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        self.assertEqual(response["request_id"], "test-1")
        self.assertEqual(response["intent_hash"], hashlib.sha256(canonical).hexdigest())
        self.assertEqual(response["status"], "COMPLETED")
        self.assertEqual(response["decision"], "ALLOW")
        self.assertTrue(response["policy"]["allowed"])
        self.assertEqual(
            response["policy"]["matched_rule"],
            "json-policy-recipient-allow-list",
        )
        self.assertEqual(response["risk"]["decision"], "ALLOW")
        self.assertEqual(response["risk"]["risk_score"], 0)

    def test_wallet_identity_is_hash_bound_and_does_not_change_recipient_policy(self):
        request = make_request()
        transaction = request["intent"]["transaction"]
        transaction["amount_yocto"] = "1000000000000000000000"
        identity = {"network": "testnet", "accountId": "alice.near", "publicKey": "ed25519:" + "1" * 32}
        transaction["wallet_identity"] = identity
        allowed = self.evaluate(request)
        self.assertEqual(allowed["decision"], "ALLOW")
        self.assertEqual(self.evaluate_policy_only(request)["allowed"], True)
        identity["publicKey"] = "ed25519:" + "2" * 32
        self.assertNotEqual(self.evaluate(request)["intent_hash"], allowed["intent_hash"])
        for key, value in (("network", "mainnet"), ("accountId", "other.testnet"), ("publicKey", "invalid")):
            previous = identity[key]
            identity[key] = value
            self.assertEqual(self.evaluate(request)["status"], "INVALID_INPUT")
            self.assertEqual(self.evaluate_policy_only(request)["status"], "INVALID_INPUT")
            identity[key] = previous
        transaction["amount_yocto"] = "1"
        self.assertEqual(self.evaluate(request)["status"], "INVALID_INPUT")
        self.assertEqual(self.evaluate_policy_only(request)["status"], "INVALID_INPUT")

    def test_policy_only_gate_returns_no_risk_result(self):
        request = make_request()
        request["intent"]["transaction"].pop("previous_interactions")
        request["intent"]["transaction"].pop("account_age_days")

        with patch(
            "sentinel_guard.json_adapter.simulate_transaction",
            side_effect=AssertionError("risk engine must not run in policy-only mode"),
        ):
            response = self.evaluate_policy_only(request)

        self.assertEqual(
            set(response),
            {"request_id", "intent_hash", "status", "allowed", "reason", "matched_rule", "error"},
        )
        self.assertEqual(response["status"], "POLICY_EVALUATED")
        self.assertTrue(response["allowed"])
        self.assertEqual(response["matched_rule"], "json-policy-recipient-allow-list")
        self.assertIsNone(response["error"])
        self.assertNotIn("risk", response)

    def test_history_unknown_zero_and_nonzero_survive_json_reporting(self):
        for field in ("account_age_days", "previous_interactions"):
            for value, status in ((None, "UNKNOWN"), (0, "PROVIDED_ZERO"), (100, "PROVIDED_NONZERO")):
                with self.subTest(field=field, value=value):
                    request = make_request()
                    request["intent"]["transaction"].pop(field)
                    if value is not None:
                        request["intent"]["transaction"][field] = value
                    response = self.evaluate(request)
                    self.assertEqual(response["risk"]["context"][field], {
                        "status": status, "value": value,
                    })
                    self.assertEqual(response["risk"]["risk_score"],
                                     (15 if field == "account_age_days" else 10) if value == 0 else 0)

    def test_native_code_record_is_hash_bound_and_not_a_learned_baseline(self):
        request = make_request()
        check = {
            "status": "NOT_APPLICABLE", "network": "testnet", "accountId": "alice.near",
            "codeHash": "1" * 32, "baselineHash": None,
        }
        request["intent"]["transaction"]["recipient_code_check"] = check
        response = self.evaluate(request)
        self.assertEqual(response["decision"], "ALLOW")
        self.assertEqual(response["risk"]["risk_score"], 0)
        original_hash = response["intent_hash"]
        check["codeHash"] = "1" * 31 + "2"
        self.assertNotEqual(self.evaluate(request)["intent_hash"], original_hash)

    def test_code_integrity_record_cannot_hide_changed_or_conflicting_signals(self):
        request = make_request()
        check = {
            "status": "CHANGED", "network": "testnet", "accountId": "alice.near",
            "codeHash": "1" * 31 + "2", "baselineHash": "1" * 32,
        }
        request["intent"]["transaction"]["recipient_code_check"] = check
        self.assertEqual(self.evaluate(request)["decision"], "BLOCK")
        check["status"] = "MATCHED"
        self.assertEqual(self.evaluate(request)["decision"], "BLOCK")
        self.assertEqual(self.evaluate_policy_only(request)["status"], "INVALID_INPUT")
        check.update(status="NOT_APPLICABLE", baselineHash=None)
        request["intent"]["transaction"]["recipient_code_changed"] = True
        self.assertEqual(self.evaluate(request)["decision"], "BLOCK")

    def test_non_native_action_cannot_use_the_not_applicable_code_exception(self):
        from sentinel_guard.transaction_simulator import simulate_transaction

        request = make_request()
        transaction = request["intent"]["transaction"]
        transaction["recipient_code_check"] = {
            "status": "NOT_APPLICABLE", "network": "testnet", "accountId": "alice.near",
            "codeHash": "1" * 32, "baselineHash": None,
        }
        request["intent"]["action"] = "function_call"
        self.assertEqual(self.evaluate(request)["status"], "INVALID_INPUT")
        transaction["amount_yocto"] = 1
        result = simulate_transaction("function_call", "alice.near", transaction, None)
        self.assertEqual(result.status.value, "INVALID_INPUT")
        self.assertEqual(result.policy.status.value, "NOT_EVALUATED")
        self.assertEqual(result.risk.status.value, "NOT_EVALUATED")

    def test_policy_only_denies_unapproved_recipient_without_running_risk(self):
        request = make_request()
        request["intent"]["resource"] = "mallory.near"
        request["intent"]["transaction"]["recipient"] = "mallory.near"

        response = self.evaluate_policy_only(request)

        self.assertEqual(response["status"], "POLICY_EVALUATED")
        self.assertFalse(response["allowed"])
        self.assertEqual(response["reason"], "recipient_not_allowed")
        self.assertIsNone(response["matched_rule"])

    def test_policy_only_missing_policy_or_invalid_input_fails_closed(self):
        missing_policy = self.evaluate_policy_only(make_request(), policy_path=None)
        self.assertEqual(missing_policy["status"], "ERROR")
        self.assertIsNone(missing_policy["allowed"])
        self.assertIsNotNone(missing_policy["error"])

        invalid = make_request()
        invalid["intent"]["transaction"]["amount_yocto"] = "01"
        invalid_response = self.evaluate_policy_only(invalid)
        self.assertEqual(invalid_response["status"], "INVALID_INPUT")
        self.assertIsNone(invalid_response["allowed"])
        self.assertIsNotNone(invalid_response["error"])

        invalid_history = make_request()
        invalid_history["intent"]["transaction"]["account_age_days"] = -1
        history_response = self.evaluate_policy_only(invalid_history)
        self.assertEqual(history_response["status"], "INVALID_INPUT")
        self.assertIsNone(history_response["allowed"])

    def test_explicit_recipient_is_allowed_at_the_exact_amount_cap(self):
        request = make_request()
        request["intent"]["transaction"]["amount_yocto"] = "20000000000000000000000000"

        response = self.evaluate(request)

        self.assertEqual((response["status"], response["decision"]), ("COMPLETED", "WARN"))
        self.assertTrue(response["policy"]["allowed"])

    def test_accepts_defiaudit_testnet_account_in_request_and_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            policy_path = Path(directory) / "policy.json"
            self.write_policy(policy_path, ["defiaudit0x.testnet"])
            request = make_request()
            request["intent"]["resource"] = "defiaudit0x.testnet"
            request["intent"]["transaction"]["recipient"] = "defiaudit0x.testnet"

            response = self.evaluate(request, policy_path=policy_path)

        self.assertEqual((response["status"], response["decision"]), ("COMPLETED", "ALLOW"))
        self.assertTrue(response["policy"]["allowed"])

    def test_rejects_malformed_account_ids_in_request_recipient_and_resource(self):
        invalid_ids = (
            "a",
            "Alice.testnet",
            ".alice",
            "alice.",
            "alice..testnet",
            "alice--testnet",
            "alice/testnet",
            "alice testnet",
            "é.testnet",
            "a" * 65,
        )
        for account_id in invalid_ids:
            with self.subTest(field="recipient", account_id=account_id):
                request = make_request()
                request["intent"]["transaction"]["recipient"] = account_id
                response = self.evaluate(request)
                self.assertEqual(response["status"], "INVALID_INPUT")
                self.assertEqual(response["decision"], "BLOCK")
                self.assertEqual(response["policy"]["status"], "NOT_EVALUATED")
                self.assertEqual(response["risk"]["status"], "NOT_EVALUATED")

            with self.subTest(field="resource", account_id=account_id):
                request = make_request()
                request["intent"]["resource"] = account_id
                response = self.evaluate(request)
                self.assertEqual(response["status"], "INVALID_INPUT")
                self.assertEqual(response["decision"], "BLOCK")
                self.assertEqual(response["policy"]["status"], "NOT_EVALUATED")
                self.assertEqual(response["risk"]["status"], "NOT_EVALUATED")

    def test_rejects_malformed_account_ids_in_local_policy(self):
        invalid_ids = (
            "a", "Alice.testnet", ".alice", "alice.", "alice..testnet",
            "alice/testnet", "a" * 65,
        )
        for account_id in invalid_ids:
            with self.subTest(account_id=account_id), tempfile.TemporaryDirectory() as directory:
                policy_path = Path(directory) / "policy.json"
                self.write_policy(policy_path, [account_id])
                response = self.evaluate(make_request(), policy_path=policy_path)
                self.assertEqual((response["status"], response["decision"]), ("ERROR", "BLOCK"))
                self.assertEqual(response["policy"]["status"], "ERROR")
                self.assertEqual(response["policy"]["error_stage"], "CONTRACT")

    def test_unapproved_recipient_is_denied_by_the_allow_list(self):
        request = make_request()
        request["intent"]["resource"] = "mallory.near"
        request["intent"]["transaction"]["recipient"] = "mallory.near"

        response = self.evaluate(request)

        self.assertEqual((response["status"], response["decision"]), ("COMPLETED", "BLOCK"))
        self.assertFalse(response["policy"]["allowed"])
        self.assertEqual(response["policy"]["reason"], "recipient_not_allowed")

    def test_amount_over_exact_decimal_cap_is_denied(self):
        request = make_request()
        request["intent"]["transaction"]["amount_yocto"] = "20000000000000000000000001"

        response = self.evaluate(request)

        self.assertEqual((response["status"], response["decision"]), ("COMPLETED", "BLOCK"))
        self.assertFalse(response["policy"]["allowed"])
        self.assertEqual(response["policy"]["reason"], "amount_limit_exceeded")

    def test_missing_policy_path_fails_closed(self):
        response = self.evaluate(make_request(), policy_path=None)

        self.assertEqual((response["status"], response["decision"]), ("ERROR", "BLOCK"))
        self.assertEqual(response["policy"]["status"], "ERROR")
        self.assertEqual(response["policy"]["error_stage"], "LOOKUP")
        self.assertEqual(response["risk"]["status"], "NOT_EVALUATED")

    def test_malformed_policy_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            policy_path = Path(directory) / "policy.json"
            policy_path.write_text('{"version":', encoding="utf-8")

            response = self.evaluate(make_request(), policy_path=policy_path)

        self.assertEqual((response["status"], response["decision"]), ("ERROR", "BLOCK"))
        self.assertEqual(response["policy"]["status"], "ERROR")
        self.assertEqual(response["policy"]["error_stage"], "CONTRACT")

    def test_invalid_policy_schema_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            policy_path = Path(directory) / "policy.json"
            policy_path.write_text('{"version": 1, "default": "allow"}', encoding="utf-8")

            response = self.evaluate(make_request(), policy_path=policy_path)

        self.assertEqual((response["status"], response["decision"]), ("ERROR", "BLOCK"))
        self.assertEqual(response["policy"]["status"], "ERROR")
        self.assertEqual(response["policy"]["error_stage"], "CONTRACT")

    def test_rejects_unsupported_action_and_extra_transaction_fields(self):
        call_request = make_request()
        call_request["intent"]["action"] = "function_call"
        extra_field_request = make_request()
        extra_field_request["intent"]["transaction"]["method_name"] = "transfer"

        for request in (call_request, extra_field_request):
            with self.subTest(request=request):
                response = self.evaluate(request)
                self.assertEqual(response["status"], "INVALID_INPUT")
                self.assertEqual(response["decision"], "BLOCK")
                self.assertEqual(response["policy"]["status"], "NOT_EVALUATED")

    def test_rejects_noncanonical_or_non_string_amount(self):
        for amount in (1, "01", "-1", "1.0", "x" * 81):
            with self.subTest(amount=amount):
                request = make_request()
                request["intent"]["transaction"]["amount_yocto"] = amount
                response = self.evaluate(request)
                self.assertEqual(response["status"], "INVALID_INPUT")
                self.assertEqual(response["decision"], "BLOCK")

    def test_risk_warning_and_block_are_returned_as_completed_not_allow(self):
        warning = make_request()
        warning["intent"]["transaction"]["amount_yocto"] = "11000000000000000000000000"
        blocked = make_request()
        blocked["intent"]["transaction"]["known_malicious"] = True

        warning_response = self.evaluate(warning)
        blocked_response = self.evaluate(blocked)

        self.assertEqual((warning_response["status"], warning_response["decision"]), ("COMPLETED", "WARN"))
        self.assertEqual((blocked_response["status"], blocked_response["decision"]), ("COMPLETED", "BLOCK"))

    def test_benign_risk_reason_can_coexist_with_completed_allow(self):
        request = make_request()
        request["intent"]["transaction"]["account_age_days"] = 1

        response = self.evaluate(request)

        self.assertEqual((response["status"], response["decision"]), ("COMPLETED", "ALLOW"))
        self.assertEqual(response["risk"]["risk_score"], 15)
        self.assertEqual(
            response["risk"]["reasons"], ["Account is less than 7 days old"]
        )
        self.assertEqual(
            response["reasons"], ["Risk: Account is less than 7 days old"]
        )

    def test_resource_mismatch_is_invalid_input(self):
        request = make_request()
        request["intent"]["resource"] = "mallory.near"

        response = self.evaluate(request)

        self.assertEqual(response["status"], "INVALID_INPUT")
        self.assertEqual(response["decision"], "BLOCK")

    def test_explicit_resource_rejects_missing_or_invalid_recipient(self):
        requests = []
        missing_recipient = make_request()
        del missing_recipient["intent"]["transaction"]["recipient"]
        requests.append(("missing", missing_recipient))
        for label, recipient in (("null", None), ("non-string", 123), ("empty", ""), ("whitespace", " \t ")):
            request = make_request()
            request["intent"]["transaction"]["recipient"] = recipient
            requests.append((label, request))

        for label, request in requests:
            with self.subTest(recipient=label):
                response = self.evaluate(request)
                self.assertEqual(response["status"], "INVALID_INPUT")
                self.assertEqual(response["decision"], "BLOCK")
                self.assertEqual(response["policy"]["status"], "NOT_EVALUATED")
                self.assertEqual(response["risk"]["status"], "NOT_EVALUATED")

    def test_cli_reads_one_json_request_and_writes_one_response(self):
        request = make_request()
        completed = subprocess.run(
            [str(PYTHON), "-I", "-S", str(PROJECT_ROOT / "sentinel_guard" / "json_adapter.py")],
            input=json.dumps(request),
            capture_output=True,
            text=True,
            env={**os.environ, POLICY_ENV_VAR: str(DEMO_POLICY_PATH)},
            cwd=PROJECT_ROOT,
            check=False,
            timeout=5,
        )

        self.assertEqual(completed.returncode, 0, msg=completed.stderr)
        self.assertEqual(completed.stderr, "")
        response = json.loads(completed.stdout)
        self.assertEqual(response["request_id"], request["request_id"])
        self.assertEqual(response["status"], "COMPLETED")
        self.assertEqual(response["decision"], "ALLOW")

    def test_cli_fails_closed_when_policy_is_unset(self):
        completed = subprocess.run(
            [str(PYTHON), "-I", "-S", str(PROJECT_ROOT / "sentinel_guard" / "json_adapter.py")],
            input=json.dumps(make_request()),
            capture_output=True,
            text=True,
            env={key: value for key, value in os.environ.items() if key != POLICY_ENV_VAR},
            cwd=PROJECT_ROOT,
            check=False,
            timeout=5,
        )

        self.assertEqual(completed.returncode, 0, msg=completed.stderr)
        response = json.loads(completed.stdout)
        self.assertEqual((response["status"], response["decision"]), ("ERROR", "BLOCK"))
        self.assertEqual(response["policy"]["error_stage"], "LOOKUP")

    def test_cli_fails_closed_on_malformed_json(self):
        completed = subprocess.run(
            [str(PYTHON), "-I", "-S", str(PROJECT_ROOT / "sentinel_guard" / "json_adapter.py")],
            input="{not json",
            capture_output=True,
            text=True,
            cwd=PROJECT_ROOT,
            check=False,
            timeout=5,
        )

        self.assertEqual(completed.returncode, 0, msg=completed.stderr)
        response = json.loads(completed.stdout)
        self.assertEqual(response["status"], "ERROR")
        self.assertEqual(response["decision"], "BLOCK")
        self.assertEqual(response["policy"]["status"], "NOT_EVALUATED")

    def test_cli_rejects_duplicate_keys_in_raw_json_request(self):
        request = make_request()
        raw_request = '{"request_id":"first",' + json.dumps(request)[1:]
        completed = subprocess.run(
            [str(PYTHON), "-I", "-S", str(PROJECT_ROOT / "sentinel_guard" / "json_adapter.py")],
            input=raw_request,
            capture_output=True,
            text=True,
            env={**os.environ, POLICY_ENV_VAR: str(DEMO_POLICY_PATH)},
            cwd=PROJECT_ROOT,
            check=False,
            timeout=5,
        )

        self.assertEqual(completed.returncode, 0, msg=completed.stderr)
        response = json.loads(completed.stdout)
        self.assertEqual(response["status"], "ERROR")
        self.assertEqual(response["decision"], "BLOCK")
        self.assertEqual(response["policy"]["status"], "NOT_EVALUATED")


if __name__ == "__main__":
    unittest.main()
