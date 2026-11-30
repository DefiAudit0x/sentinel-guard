# Sentinel Guard Local API Contract

This document describes the behavior implemented by the current local Python prototype. It is a deterministic input evaluator only: it does not connect to a NEAR network, inspect chain state, sign or submit transactions, or establish that a transaction is safe in production.

## Public entry point

```python
simulate_transaction(
    action: str,
    resource: str | None,
    transaction: dict[str, Any],
    policy_engine: Any,
) -> SimulationResult
```

The simulator first validates the request wrapper. For a valid wrapper, it evaluates policy and transaction risk independently, even if one evaluator errors. A supplied `resource` requires `transaction["recipient"]` to be a valid non-empty string and must exactly match it; a missing, invalid, or mismatched recipient/resource pair is rejected as `INVALID_INPUT` before either evaluator runs. If `resource` is `None` and the transaction recipient is a valid non-empty string, that recipient is used for policy evaluation. This ensures recipient-specific `DENY` rules still override a general `ALLOW` rule when callers omit `resource`. The transaction's recipient is also passed to risk analysis.

### Request wrapper

| Argument | Requirement |
| --- | --- |
| `action` | A non-empty string after whitespace trimming. The original string is passed through and matched exactly; it is not normalized. |
| `resource` | `None` or a non-empty string after whitespace trimming. A supplied value requires a valid non-empty string recipient and must exactly equal it. If omitted and the recipient is valid, the recipient is used for policy matching. |
| `transaction` | A dictionary whose keys are all strings. Transaction-field validation is performed by the risk analyzer, not by wrapper validation. |
| `policy_engine` | An object with a callable `evaluate(action, resource)` method. Its result must be a `PolicyDecision` with a boolean `allowed`, a non-empty string `reason`, and `matched_rule` either a string or `None`. |

If wrapper validation fails, the simulator returns `decision=BLOCK`, `status=INVALID_INPUT`, both evaluator statuses `NOT_EVALUATED`, and the wrapper validation messages in `reasons`. Neither evaluator is called. A missing or malformed risk field is **not** a wrapper error: it is reported by the risk evaluator as an evaluated `BLOCK` result. When `resource=None` and the recipient is missing or invalid, policy receives `None` and the risk evaluator blocks the invalid transaction recipient. When an explicit resource is supplied with a missing, non-string, empty, or whitespace-only recipient, the wrapper instead returns `INVALID_INPUT` before either evaluator runs.

## Policy contract

The built-in policy API is `PolicyRule(name, effect, action, resource=None)` and `PolicyEngine(rules=())`. `effect` must be `Effect.ALLOW` or `Effect.DENY`; a rule's name and action must be non-empty strings, and a supplied resource must also be non-empty. A rule with `resource=None` applies to every resource for its action. Otherwise both `action` and `resource` must match exactly (case-sensitive string equality).

Policy evaluation uses **deny-overrides** and **default-deny**:

1. Any matching deny rule wins over matching allow rules, regardless of declaration order.
2. If there is no matching deny, the first matching allow rule allows the request.
3. If no rule matches, the result is denied by default.

The built-in `PolicyDecision` contains `allowed: bool`, `reason: str`, and `matched_rule: str | None`. Its `reason` is `explicit_deny`, `matched_allow_rule`, or `default_deny`. `matched_rule` is the name of the selected deny/allow rule, or `None` for default-deny. A policy denial is a normal security decision, not an evaluator error.

## Transaction fields and risk analysis

The `transaction` dictionary is the risk analyzer's input. `recipient` and `amount_yocto` are functionally required for a non-blocking risk evaluation: omitting either makes risk return `BLOCK` with score `100`. Unknown string-keyed fields are ignored by the current analyzer.

| Field | Required / default | Accepted value and behavior |
| --- | --- | --- |
| `recipient` | Required | Non-empty string after whitespace trimming. An absent, non-string, empty, or whitespace-only value returns `BLOCK` / `100` with `Missing or invalid recipient`. |
| `amount_yocto` | Required | Non-negative Python `int`, explicitly excluding `bool`. The unit is **yoctoNEAR** (`1 NEAR = 10**24 yoctoNEAR`). A missing, non-integer, float, or boolean returns `BLOCK` / `100` with `Invalid transaction amount`; a negative integer returns `BLOCK` / `100` with `Negative transaction amount`. |
| `recipient_is_contract` | Optional; `False` | Must be a boolean when supplied; otherwise returns `BLOCK` / `100` with `Invalid recipient_is_contract value`. `True` independently adds 5 points and the reason `Recipient is a smart contract`. |
| `recipient_code_changed` | Optional; `False` | Must be a boolean when supplied; otherwise returns `BLOCK` / `100` with `Invalid recipient_code_changed value`. `True` adds 50 points regardless of `recipient_is_contract`, with reason `Recipient code hash changed`. |
| `known_malicious` | Optional; `False` | Must be a boolean when supplied; otherwise returns `BLOCK` / `100` with `Invalid known_malicious value`. After the other risk inputs have passed validation, `True` immediately returns `BLOCK` / `100` with `Recipient is marked as known malicious`. This is a caller-supplied flag, not a reputation lookup or a claim verified by Sentinel Guard. |
| `previous_interactions` | Optional; `UNKNOWN` | Non-negative Python `int`, excluding `bool`. An explicitly supplied `0` adds 10 points with reason `No previous interaction with recipient`. Missing values add no points. Invalid values return `BLOCK` / `100` with `Invalid previous interaction count`. |
| `account_age_days` | Optional; `UNKNOWN` | Non-negative Python `int`, excluding `bool`. A supplied value below 7 adds 15 points with reason `Account is less than 7 days old`. Missing values add no points. Invalid values return `BLOCK` / `100` with `Invalid account age`. |
| `recipient_code_check` | Optional; absent | Derived preflight record with exactly `status`, `network`, `accountId`, `codeHash`, and `baselineHash`. A native-transfer `NOT_APPLICABLE` record has a null baseline and adds no code points. Strict `MATCHED`/`CHANGED` records require valid hashes and a consistent exact comparison. Contradictory records or simultaneous legacy code flags block. See [policy rationale](NATIVE_TRANSFER_POLICY.md). |

Missing history stays `UNKNOWN` and contributes no points. Evaluated results expose `risk.context` with an entry for each history field: `{status: "UNKNOWN", value: null}`, `{status: "PROVIDED_ZERO", value: 0}`, or `{status: "PROVIDED_NONZERO", value: <exact integer>}`. Supplied values are caller assertions, not independent verification; callers should establish them from reliable account/history records. Explicit null remains invalid. An unevaluated/error risk result has `context: null`.

### Risk score and decision

For validated inputs, the analyzer adds the following deterministic signals:

| Condition | Points |
| --- | ---: |
| `recipient_code_changed` is `True` | 50 |
| `amount_yocto` is strictly greater than `10 * 10**24` (more than 10 NEAR) | 30 |
| Supplied `account_age_days < 7` | 15 |
| Supplied `previous_interactions == 0` | 10 |
| `recipient_is_contract` is `True` | 5 |

Exactly 10 NEAR does not trigger the amount signal. For the ordinary scoring path, the analyzer sums the applicable points and caps the returned score at 100. Scores of 50 or higher yield `RiskDecision.BLOCK`; scores from 20 through 49 yield `WARN`; lower scores yield `ALLOW`. All five point weights and these decision thresholds are experimental prototype heuristics, not validated or calibrated production rules or an established security standard. They do not establish that a transaction is safe or unsafe. `RiskResult` contains `decision`, `risk_score`, and a tuple of explanatory `reasons`.

`known_malicious=True` follows a separate immediate-block path after input validation: it returns `BLOCK` / `100` without calculating or adding the weighted risk signals. It is not a point in the score sum. Because validation runs first, an invalid recipient, amount, count, age, or supplied boolean is reported as an invalid-input risk `BLOCK` even if `known_malicious=True` is also present.

## Result fields and status meanings

The simulator returns a `SimulationResult` with:

| Field | Type | Meaning |
| --- | --- | --- |
| `decision` | `SimulationDecision` | The combined outcome: `ALLOW`, `WARN`, or `BLOCK`. |
| `status` | `SimulationStatus` | Overall processing outcome: `COMPLETED`, `ERROR`, or `INVALID_INPUT`. |
| `policy` | `PolicyEvaluation` | Policy evaluator status and, when available, allow/deny details or error information. |
| `risk` | `RiskEvaluation` | Risk evaluator status and, when available, risk decision, score, and reasons or error information. |
| `reasons` | `tuple[str, ...]` | Combined explanatory messages in policy-then-risk order. |

These enums describe different layers and are not interchangeable:

- **`SimulationDecision`** is the final combined decision (`ALLOW`, `WARN`, `BLOCK`).
- **`SimulationStatus`** says whether the wrapper was invalid, an evaluator failed technically, or processing completed (`INVALID_INPUT`, `ERROR`, `COMPLETED`).
- **`EvaluationStatus`**, held separately by `policy.status` and `risk.status`, says whether that evaluator ran and returned a valid result (`EVALUATED`, `ERROR`, `NOT_EVALUATED`).
- The risk engine's **`RiskDecision`** (`ALLOW`, `WARN`, `BLOCK`) is only its own assessment, not the final simulation decision.

## Combining policy and risk

After a valid wrapper, both evaluators are attempted independently. The final outcome is combined as follows:

| Policy result | Risk result | Final decision |
| --- | --- | --- |
| Allowed | `ALLOW` | `ALLOW` |
| Allowed | `WARN` | `WARN` (not upgraded to `ALLOW`) |
| Denied | Any valid risk decision | `BLOCK` |
| Allowed | `BLOCK` | `BLOCK` |
| Either evaluator has status `ERROR` | Any other result | `BLOCK` |

A normal policy denial, risk warning, or risk block is a completed evaluation: `SimulationStatus.COMPLETED`. A technically failing policy or risk evaluator produces `SimulationStatus.ERROR` and final `BLOCK`; the other evaluator is still attempted. A valid wrapper with risk-invalid transaction fields is also `COMPLETED` when both evaluators ran successfully—the risk evaluation itself returns `BLOCK` / `100`. Only invalid wrapper fields produce `SimulationStatus.INVALID_INPUT` and leave both evaluator statuses as `NOT_EVALUATED`.

Policy evaluator errors record `error_stage`: `LOOKUP` when accessing `evaluate` fails, `CONTRACT` when it is not callable or returns a malformed/incorrect decision object, and `CALL` when invoking it raises. Risk evaluator errors have an `error` string but no stage. `ERROR` is an operational result, distinct from a policy/risk security rejection represented by a completed `BLOCK`.

## Local example

Run this from the repository root. The example supplies all transaction fields explicitly and uses the in-memory policy engine; it does not make a network request or execute a transaction.

```python
from sentinel_guard.policy_engine import Effect, PolicyEngine, PolicyRule
from sentinel_guard.transaction_simulator import simulate_transaction

policy = PolicyEngine([
    PolicyRule(
        name="allow-transfer",
        effect=Effect.ALLOW,
        action="transfer",
        resource="alice.near",
    ),
])

transaction = {
    "recipient": "alice.near",
    "amount_yocto": 1 * 10**24,  # 1 NEAR, in integer yoctoNEAR
    "recipient_is_contract": False,
    "recipient_code_changed": False,
    "known_malicious": False,  # supplied by the caller; not verified by the analyzer
    "previous_interactions": 3,
    "account_age_days": 365,
}

result = simulate_transaction(
    action="transfer",
    resource="alice.near",
    transaction=transaction,
    policy_engine=policy,
)

print(result.status.value, result.decision.value)
print(result.policy.status.value, result.policy.allowed, result.policy.reason)
print(result.risk.status.value, result.risk.decision.value, result.risk.risk_score)
```

With these values the local result is `COMPLETED ALLOW`; policy allows the exact action/resource, and the risk score is 0. This is only an example of the implemented local contract, not evidence of network or production protection.


## NEAR testnet JavaScript preflight

`examples/near_testnet_preflight.js` is a separate integration layer; it does not change the Python simulator contract above. It accepts only a supported native transfer intent and requires a connected `NearConnector` configured as `new NearConnector({ network: "testnet" })`. The host application must have completed any wallet connection separately. The adapter calls the existing connector's `wallet()` and the returned wallet's `getAccounts()` only; it does not call `connect()`.

The adapter builds one immutable-by-copy intent with `action: "transfer"`, `resource` equal to the exact recipient, and transaction fields `recipient`, canonical decimal-string `amount_yocto`, and the caller's JSON context. Reserved context keys cannot override `recipient` or `amount_yocto`; the preflight also rejects caller-supplied `recipient_is_contract`, `recipient_code_changed`, and `recipient_code_check`. The initial intent is submitted to the request-bound policy-only bridge; after read-only account checks, the ordinary bridge evaluates local policy and risk on the final intent containing the derived code-check record. That exact final intent is returned to the browser and hashed during review and outcome verification. Unsupported context fields and invalid amounts fail closed in the local adapter.

### Recipient code-hash check

The bridge exposes a distinct policy-only evaluation for this first gate. It checks the configured policy and request shape but does not run the risk engine. Its request-bound response has `request_id`, `intent_hash`, `status`, `allowed`, `reason`, `matched_rule`, and `error`; it has no combined `decision` or risk fields. Only `status: "POLICY_EVALUATED"` with `allowed: true` proceeds. Policy denial, policy/configuration error, invalid input, or a technical failure stops before wallet access and before any RPC. Risk is evaluated only after the read-only account checks. Missing `account_age_days` or `previous_interactions` remains unknown and adds no points; established adverse values retain their existing reasons and points.

A native `Transfer` does not execute recipient contract code. Without an explicit operator integrity policy, its code check is `NOT_APPLICABLE`, with the observed hash and `baselineHash: null`; no baseline is learned and no unchanged-code claim is made. Setting server-side `SENTINEL_GUARD_CODE_HASH_BASELINES` retains the strict integrity policy. A trusted host may also require it with `requireCodeIntegrity: true`; false cannot disable an existing environment setting. Browser requests cannot set that option. Contract calls remain unsupported and rejected. See [technical rationale](NATIVE_TRANSFER_POLICY.md).

When integrity is required, the baseline setting must be a JSON array of records with exactly `network`, `account_id`, and `code_hash` fields; each entry binds `network: "testnet"`, an exact valid lowercase account ID, and a valid 32-byte base58 code hash. There can be only one entry per account. The configuration must not be embedded in browser code or public files. A missing, malformed, or nonmatching recipient configuration leaves the comparison `UNKNOWN` and returns `NEEDS_REVIEW` before wallet or RPC access, with `guard: null` and the prior policy-only result under `preliminaryPolicy`.

After policy allows and any required baseline is available, the adapter reads the selected sender and exact recipient with `view_account`. It records `recipient_code_check` inside the final canonical transaction intent. On the strict path, `MATCHED`/`CHANGED` is derived by exact comparison; a change adds 50 risk points, including code removal, and a current local contract adds 5. On the native path without an integrity requirement, `NOT_APPLICABLE` adds neither signal. `known_malicious` remains caller-supplied and is not independently verified. A missing account, RPC error, malformed response, timeout, or failure to confirm Testnet still returns `NEEDS_REVIEW` with `guard: null` and code status `UNKNOWN`.

### JSON adapter local policy

`sentinel_guard/json_adapter.py` loads its policy path from `SENTINEL_GUARD_POLICY_FILE`; `evaluate_request(request, policy_path)` also accepts an explicit path for local callers and tests. There is no implicit allow policy. An unset path, unreadable file, malformed JSON, duplicate key, or invalid schema returns `ERROR` / `BLOCK`, marks policy evaluation as `ERROR`, and does not evaluate risk or continue to a callback.

The file must contain exactly these version-1 fields:

```json
{
  "version": 1,
  "default": "deny",
  "allowed_recipients": ["alice.near"],
  "max_amount_yocto": "20000000000000000000000000"
}
```

`allowed_recipients` contains unique valid lowercase NEAR account IDs of 2–64 characters, using `[a-z0-9]+` segments separated only by `.`, `_`, or `-`; no case folding or trimming is applied. The request's transaction recipient and any supplied `resource` use the same grammar, and `resource` must exactly match the transaction recipient. An empty allow-list is valid and denies every recipient. `max_amount_yocto` is a canonical non-negative decimal string of at most 80 digits, and policy compares it with the canonical transaction amount as an exact Python integer (yoctoNEAR), never a float. Equality with the cap is allowed by policy; larger amounts are denied. `examples/test_policy.json` is fictional test/demo data only and is not a recommended or inferred financial policy.

After the policy-only result allows, the adapter sends read-only JSON-RPC `status` and `query` (`request_type: "view_account"`, `finality: "final"`) requests for both the selected sender and recipient to the fixed `https://rpc.testnet.near.org` endpoint. Each account read requires `status.result.chain_id === "testnet"`. The bridge then runs the ordinary policy-and-risk evaluation once using the original caller context plus the derived recipient code signals; a final `WARN` or `BLOCK` is returned as `NEEDS_REVIEW` or `BLOCKED`, respectively. Multiple connected accounts require an explicit account ID.

The module returns `PREPARED_NOT_SUBMITTED` only after policy allows, both account reads succeed, code integrity is either `NOT_APPLICABLE` or `MATCHED`, and the final bridge result is `COMPLETED` + `ALLOW`. It never invokes transaction signing/submission. This result is not signing authorization, fee estimation, a success guarantee, or evidence of production security. Balance, metadata, and caller-supplied context may be stale or incomplete. Tests use mocked RPC and do not contact Testnet.

The separate generic preflight example accepts a host-supplied `NearConnector`; its wallet integration guidance remains in [NEAR's Wallet Login documentation](https://docs.near.org/web3-apps/tutorials/wallet-login) and the [NEAR Connect repository](https://github.com/azbang/near-connect). The local Meteor browser UI described below uses the official [`@meteorwallet/sdk`](https://www.npmjs.com/package/@meteorwallet/sdk) instead.

### Local wallet UI boundary

`ui/main.mjs` dynamically imports `@meteorwallet/sdk` only after the user clicks Connect. It initializes the SDK with `webpage_local_storage`, application-origin partner metadata, the Meteor Mobile bridge disabled, and both account-transfer and new-key-transfer surfaces disabled. Connect requests only `near::sign_in` targeting `{ blockchain: "near", network: "testnet" }`; it omits `addFunctionCallKey`. Ordinary sign-in does not request a message signature or transaction, and there is no auto-connect. The saved Testnet account record is not a live wallet account list and is not proof of current wallet ownership.

The separate Verify action obtains a two-minute, single-use challenge from `POST /api/wallet/challenge`, asks Meteor to sign the exact server-issued message with `near::sign_message`, and sends the returned account ID, public key, signature, and challenge ID to `POST /api/wallet/verify`. The challenge binds the account, Testnet network and chain, purpose, nonce, expiry, full application audience, and NEP-413 recipient. The recipient is the host derived from the audience; the browser passes that exact string to Meteor, and the server uses the same stored recipient in NEP-413 digest verification. Challenge and session cookies are HttpOnly and SameSite=Strict. The server checks Testnet RPC status and requires the proof key to have current FullAccess on the claimed account. A successful proof creates a ten-minute in-memory session; `GET /api/wallet/session` rechecks the key. Same-origin browsers may omit Origin on that read-only GET, but wallet challenge and verify POSTs require the exact approved application origin. The only approved origins are the loopback development origin and the configured authenticated proxy origin.

`POST /api/self-transfer/preflight` requires that session and accepts only the authenticated Testnet account as both signer and receiver, one native `Transfer` of exactly `1000000000000000000000` yoctoNEAR, and the two documented optional context fields. The existing server-side recipient policy, risk checks, account/balance reads, and any configured code-integrity requirement still apply; a new authenticated account is not automatically policy-allowed. The canonical guarded intent includes the verified account and public key, and the review binds that intent, network, signer, receiver, action, and amount. An untouched review closes after two minutes. Only a separate second click can create the SDK's `near::sign_transactions` action; immediately beforehand the UI rechecks the session, exact saved Testnet account record, and frozen review. The SDK request targets that account, contains exactly one native transfer, and sets `useFunctionCallKey: false`. After handing the request to Meteor, the page cannot cancel an opened wallet prompt and locks another attempt for the rest of the loaded page session. Reloading clears only that local UI state and does not establish the prior outcome. This remains a client-side demonstration gate, not production enforcement; the wallet must still show its own confirmation. No live transfer has been tested, and no fee estimate is provided.

The Node server binds to `127.0.0.1` only. The generic `/api/preflight` remains a read-only route with its historical fixed recipient and amount cap; it does not attest wallet ownership or authorize a browser review. The identity-bound self-transfer route is separate and exact. The local policy remains server-side through `SENTINEL_GUARD_POLICY_FILE`, and startup rejects a policy path inside the generated static UI directory. Static routing is restricted to `/`, `/index.html`, and built `/assets/*` files. Tests use ephemeral keys and mocked RPC/SDK responses; no live wallet proof or transfer has been exercised.

Omitted history remains `UNKNOWN` and adds no points. Results and review distinguish unknown, supplied zero, and supplied non-zero, and disclose that the app does not independently verify history. Policy failure and invalid input still stop before RPC. Final `WARN`/`BLOCK` still prevents preparation. A prepared result requires successful account reads, the applicable code policy, and final `ALLOW`; it is not transaction authorization. The UI discloses Testnet RPC data use. Review binds the complete canonical intent, including derived code signals, and outcome verification rechecks that original binding. Tests use mocked SDK/wallet/RPC, including a real Python-to-browser review regression; they do not contact Meteor or submit a transaction.


**Policy boundary:** the JSON bridge applies only the explicitly configured local policy file. The bundled example is non-production test data; a preflight `ALLOW` is not authorization to transact, a guarantee of safety, or a claim that caller-provided risk context is verified. The risk heuristics remain experimental.
