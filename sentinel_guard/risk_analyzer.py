from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any


YOCTO_PER_NEAR = 10**24
# Experimental risk signal; this threshold is not an established security standard.
AMOUNT_RISK_THRESHOLD_YOCTO = 10 * YOCTO_PER_NEAR


class RiskDecision(str, Enum):
    ALLOW = "ALLOW"
    WARN = "WARN"
    BLOCK = "BLOCK"


@dataclass(frozen=True)
class ContextValue:
    # PROVIDED is a caller assertion, not independent historical verification.
    status: str = "UNKNOWN"
    value: int | None = None


@dataclass(frozen=True)
class RiskContext:
    account_age_days: ContextValue = ContextValue()
    previous_interactions: ContextValue = ContextValue()


def _context_value(transaction: Mapping[str, Any], field: str) -> ContextValue:
    if field not in transaction:
        return ContextValue()
    value = transaction[field]
    return ContextValue("PROVIDED_ZERO" if value == 0 else "PROVIDED_NONZERO", value)


_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
EMPTY_CODE_HASH = "1" * 32


def _valid_code_hash(value: object) -> bool:
    if not isinstance(value, str) or not 1 <= len(value) <= 44:
        return False
    decoded = 0
    for character in value:
        if character not in _BASE58:
            return False
        decoded = decoded * 58 + _BASE58.index(character)
    leading_zeroes = len(value) - len(value.lstrip("1"))
    return leading_zeroes + (decoded.bit_length() + 7) // 8 == 32


def recipient_code_signals(check: object, recipient: str) -> tuple[bool, bool]:
    """Validate the hash-bound preflight record; never turn UNKNOWN into a match.

    NOT_APPLICABLE is used only by the native-transfer JSON adapter. A native
    Transfer credits balance without executing recipient WASM. MATCHED/CHANGED
    retain the explicit operator code-integrity invariant, including code removal.
    """
    if not isinstance(check, dict) or set(check) != {
        "status", "network", "accountId", "codeHash", "baselineHash"
    }:
        raise ValueError("Invalid recipient code check")
    if (check["network"] != "testnet" or check["accountId"] != recipient
            or not _valid_code_hash(check["codeHash"])):
        raise ValueError("Invalid recipient code check")
    if check["status"] == "NOT_APPLICABLE" and check["baselineHash"] is None:
        return False, False
    baseline = check["baselineHash"]
    if not _valid_code_hash(baseline):
        raise ValueError("Invalid recipient code check")
    changed = check["codeHash"] != baseline
    if check["status"] != ("CHANGED" if changed else "MATCHED"):
        raise ValueError("Invalid recipient code check")
    return check["codeHash"] != EMPTY_CODE_HASH, changed


@dataclass(frozen=True)
class RiskResult:
    decision: RiskDecision
    risk_score: int
    reasons: tuple[str, ...]
    context: RiskContext = RiskContext()


def analyze_transaction(transaction: Mapping[str, Any]) -> RiskResult:
    """
    Deterministic transaction risk analyzer.

    Required for a non-blocking evaluation:
      - recipient: non-empty str
      - amount_yocto: non-negative int (yoctoNEAR; 1 NEAR = 10**24 yoctoNEAR)

    Optional fields and defaults:
      - recipient_is_contract: bool (False)
      - recipient_code_changed: bool (False)
      - known_malicious: bool (False)
      - previous_interactions: non-negative int (missing means UNKNOWN)
      - account_age_days: non-negative int (missing means UNKNOWN)

    Supplied history is the caller's responsibility to verify. Missing history
    contributes no risk points and does not establish a benign or adverse fact.
    """

    score = 0
    reasons = []

    recipient = transaction.get("recipient")
    amount_yocto = transaction.get("amount_yocto")
    recipient_is_contract = transaction.get(
        "recipient_is_contract", False
    )
    recipient_code_changed = transaction.get(
        "recipient_code_changed", False
    )
    known_malicious = transaction.get("known_malicious", False)
    previous_interactions = transaction.get("previous_interactions")
    account_age_days = transaction.get("account_age_days")

    # Validate input types and values.
    if not isinstance(recipient, str) or not recipient.strip():
        return RiskResult(
            RiskDecision.BLOCK,
            100,
            ("Missing or invalid recipient",),
        )

    if isinstance(amount_yocto, bool) or not isinstance(amount_yocto, int):
        return RiskResult(
            RiskDecision.BLOCK,
            100,
            ("Invalid transaction amount",),
        )

    if amount_yocto < 0:
        return RiskResult(
            RiskDecision.BLOCK,
            100,
            ("Negative transaction amount",),
        )

    if "previous_interactions" in transaction and (
        not isinstance(previous_interactions, int)
        or isinstance(previous_interactions, bool)
        or previous_interactions < 0
    ):
        return RiskResult(
            RiskDecision.BLOCK,
            100,
            ("Invalid previous interaction count",),
        )

    if "account_age_days" in transaction and (
        not isinstance(account_age_days, int)
        or isinstance(account_age_days, bool)
        or account_age_days < 0
    ):
        return RiskResult(
            RiskDecision.BLOCK,
            100,
            ("Invalid account age",),
        )

    for field in (
        "recipient_is_contract",
        "recipient_code_changed",
        "known_malicious",
    ):
        if field in transaction and not isinstance(transaction[field], bool):
            return RiskResult(
                RiskDecision.BLOCK,
                100,
                (f"Invalid {field} value",),
            )

    if "recipient_code_check" in transaction:
        try:
            if any(field in transaction for field in (
                "recipient_is_contract", "recipient_code_changed"
            )):
                raise ValueError("Conflicting recipient code signals")
            recipient_is_contract, recipient_code_changed = recipient_code_signals(
                transaction["recipient_code_check"], recipient
            )
        except ValueError as error:
            return RiskResult(RiskDecision.BLOCK, 100, (str(error),))

    context = RiskContext(
        account_age_days=_context_value(transaction, "account_age_days"),
        previous_interactions=_context_value(transaction, "previous_interactions"),
    )

    # High-confidence blocking signal.
    if known_malicious:
        return RiskResult(
            RiskDecision.BLOCK,
            100,
            ("Recipient is marked as known malicious",),
            context,
        )

    # Suspicious signals.
    if recipient_code_changed:
        score += 50
        reasons.append("Recipient code hash changed")

    if amount_yocto > AMOUNT_RISK_THRESHOLD_YOCTO:
        score += 30
        reasons.append("Transaction amount exceeds threshold")

    if account_age_days is not None and account_age_days < 7:
        score += 15
        reasons.append("Account is less than 7 days old")

    if previous_interactions == 0:
        score += 10
        reasons.append("No previous interaction with recipient")

    if recipient_is_contract:
        score += 5
        reasons.append("Recipient is a smart contract")

    # Deterministic decision thresholds.
    if score >= 50:
        decision = RiskDecision.BLOCK
    elif score >= 20:
        decision = RiskDecision.WARN
    else:
        decision = RiskDecision.ALLOW

    return RiskResult(
        decision=decision,
        risk_score=min(score, 100),
        reasons=tuple(reasons),
        context=context,
    )
