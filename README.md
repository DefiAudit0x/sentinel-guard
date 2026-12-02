# Sentinel Guard

A local-first prototype for deterministic policy and risk evaluation in NEAR applications and autonomous AI agents. Sentinel Guard produces explainable ALLOW, WARN, or BLOCK results for supported local inputs; these results do not prove that a real transaction is safe or constrain downstream wallet or executor behavior.

Prepared for **NEAR HACKATHON 2026** in the **AI Security & Defense (`security`)** track. The implemented NEAR Testnet path runs a local guard and read-only account/RPC preflight; an optional fixed 0.001 NEAR self-transfer demo can request a wallet action only after a separate review and click. These experimental client-side checks do not enforce policy on a real signer or wallet, and a live transfer has not been tested.

## Problem

AI agents and automated applications operating on NEAR need to execute transfers and contract calls without exposing user treasuries to unauthorized actions, drained funds, or recently mutated smart contracts. Relying on probabilistic LLM prompts for spending security is brittle, while scattering ad-hoc checks across application code makes security decisions opaque, hard to audit, and impossible to reproduce deterministically.

## Links

- **Live Demo**: N/A (no hosted demo; local CLI and browser UI only)
- **Contracts**: N/A (Local client-side transaction simulation & policy guard)

## How to try it

1. **Verify the test suite**:
   Follow the complete command sequence in [Quick start](#quick-start-from-a-clean-clone) below. It creates the virtual environment, installs the Python and Node dependencies, then runs the local verification suite without live network access.

2. **Run local CLI demo**:
   Run `python3 examples/local_demo.py` — the CLI evaluates three deterministic NEAR transaction scenarios (safe transfer, above-threshold warning, and explicit policy/malicious recipient block) and prints the unified decision, status, policy evaluation, risk score, and reasons for each scenario.

3. **Integrate Sentinel Guard**:
   Import `simulate_transaction`, `PolicyEngine`, `PolicyRule`, and `simulation_result_to_json` from `sentinel_guard` — evaluate supported action/resource pairs and transaction context locally. Invalid wrappers and evaluator failures fail closed; the core itself does not sign or submit transactions, and an `ALLOW` is not a safety guarantee.

## Screenshots and video

- Screenshot: ![Sentinel Guard Testnet preflight warning with entered, unverified context](docs/sentinel-guard-testnet-warn.png)
  The displayed risk inputs are manually entered and are not independently verified by the UI.
- Demo Video: [Watch the demo on X](https://x.com/DeFiAudit/status/2121264464871805227). It shows the Meteor Testnet preflight and a separate simulated red-team segment.

## Architecture

```
                                +-----------------------------+
                                | Proposed Transaction Context |
                                +--------------+--------------+
                                               |
                                               v
                                +--------------+--------------+
                                |     simulate_transaction    |
                                +--------------+--------------+
                                               |
                       +-----------------------+-----------------------+
                       |                                               |
                       v                                               v
        +--------------+--------------+                 +--------------+--------------+
        |        PolicyEngine         |                 |        RiskAnalyzer         |
        |  (Exact-match DENY/ALLOW)   |                 | (Rule-based Risk Scoring)   |
        +--------------+--------------+                 +--------------+--------------+
                       |                                               |
                       v                                               v
        +--------------+--------------+                 +--------------+--------------+
        |        PolicyResult         |                 |          RiskResult         |
        |  (allowed, matched_rule)    |                 |   (decision, risk_score)    |
        +--------------+--------------+                 +--------------+--------------+
                       |                                               |
                       +-----------------------+-----------------------+
                                               |
                                               v
                                +--------------+--------------+
                                |      SimulationResult       |
                                |   ALLOW / WARN / BLOCK      |
                                +-----------------------------+
```

Sentinel Guard follows a dual-engine architecture:
- **PolicyEngine**: Evaluates exact-match rules (`ALLOW` or `DENY`) on `(action, resource)`. DENY rules take precedence over ALLOW rules, with a default-deny model.
- **RiskAnalyzer**: Evaluates numeric risk scoring based on transfer thresholds, contract state mutation checks, interaction history, and known malicious recipient flags.
- **TransactionSimulator**: Combines policy evaluation and risk analysis into a unified `SimulationDecision` (`ALLOW`, `WARN`, `BLOCK`).

## Threat Model

Sentinel Guard addresses key attack vectors facing automated agents and NEAR applications:
1. **Malicious Recipient Drain**: Direct transfers to known drainers or unauthorized accounts are blocked by explicit `DENY` policies or flagged by high risk scores.
2. **Contract Code Mutation**: Recent smart contract deployments/mutations raise risk scores to prevent interacting with unvetted contracts.
3. **Large Outflow Risk**: Single transactions exceeding pre-configured thresholds (e.g. 10 NEAR) trigger warnings or strict review requirements.
4. **Untrusted LLM Execution**: The optional local UI can request one fixed Testnet self-transfer only after a local `ALLOW`, an exact review, and a second click. This is a client-side demonstration, not enforcement for other applications, and it cannot guarantee the behavior of the third-party wallet executor.

## Limitations

- **Local / In-Memory Evaluation**: The core simulator does not fetch RPC state. The Testnet preflight checks policy first, then reads sender and recipient when policy and any required code-integrity baseline permit it. Native transfers without an operator integrity requirement report code integrity as `NOT_APPLICABLE`. Missing history remains `UNKNOWN` and adds no points; established adverse signals can still produce `WARN`/`BLOCK`. See [native-transfer policy rationale](docs/NATIVE_TRANSFER_POLICY.md).
- **Static Policy Rules**: Current policy rules require explicit configuration in code or local policy files. The engine evaluates an action/resource pair against in-memory rules, gives explicit deny rules precedence, and denies by default when no rule permits an action.

## Requirements

- Python 3.12.x for the pinned verification environment
- Node.js 20.19 or newer, or 22.12 or newer, and npm
- No third-party Python packages are required to run the application; `pytest` is needed for the full test suite.

## Quick start from a clean clone

```bash
git clone https://github.com/DefiAudit0x/sentinel-guard.git
cd sentinel-guard
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements-test.txt
npm ci
./scripts/verify.sh
```

Use Python 3.12.x to create the project `.venv`; the verification script rejects a different Python minor version. `requirements-test.txt` pins pytest and its required Python test dependencies separately from application/runtime dependencies. `npm ci` installs the exact JavaScript dependencies from the lockfile. VS Code is configured to use `.venv/bin/python` and its built-in `unittest` support.

## Run the tests

After completing Quick start, you can run individual test suites:

```bash
.venv/bin/python -m pip install -r requirements-test.txt
.venv/bin/python -m pytest -q
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m compileall -q sentinel_guard tests
node --test tests/guarded_agent_bridge.test.js tests/near_testnet_preflight.test.js
npm run test:ui
```

Run the complete local verification sequence from the project root:

```bash
./scripts/verify.sh
```

From outside the project directory, invoke the script using the path to your local clone (replace `/path/to/sentinel-guard` with that location):

```bash
/path/to/sentinel-guard/scripts/verify.sh
```

The script finds the project root from its own location, requires the project `.venv/bin/python` to be Python 3.12.x, runs pytest, unittest, all JavaScript tests, Python compilation, and whitespace checks. The production UI bundle is built into a fresh directory under `${TMPDIR:-/tmp}` rather than the repository. The script does not install dependencies; install the pinned Python test dependencies from `requirements-test.txt` and JavaScript dependencies with `npm ci` first.

## Example

```python
from sentinel_guard.policy_engine import Effect, PolicyEngine, PolicyRule

engine = PolicyEngine([
    PolicyRule("approved-transfer", Effect.ALLOW, "transfer", "alice.near"),
])
decision = engine.evaluate("transfer", "alice.near")
print(decision.allowed, decision.reason, decision.matched_rule)
```

A rule without a `resource` applies to any resource for the exact action name. A rule with a resource matches that resource exactly. A matching deny rule overrides any matching allow rule, regardless of rule order.

## Risk analyzer amount units

The risk analyzer accepts transaction amounts in the integer field `amount_yocto`, measured in yoctoNEAR. One NEAR equals `10**24` yoctoNEAR; for example, 15 NEAR is represented as `15 * 10**24`. Floating-point values, booleans, and negative amounts are rejected.

An amount strictly greater than `10 * 10**24` yoctoNEAR (more than 10 NEAR) adds 30 risk points. Exactly 10 NEAR does not trigger this signal. This is an experimental threshold, not an established security standard.

## Caller-provided `known_malicious` signal

After input validation, `known_malicious: true` returns `BLOCK` with a risk score of 100. If the field is omitted, it defaults to `false` for this signal alone; the analyzer's other checks still apply. The caller is responsible for the value. The analyzer does not fetch malicious-address lists or independently verify the signal, so this result reflects the supplied input and does not by itself establish that the recipient is malicious.

## Local transaction simulator

`simulate_transaction(action, resource, transaction, policy_engine)` validates the request wrapper, then evaluates policy and transaction risk independently. A supplied resource must exactly match the transaction recipient; if `resource` is `None`, a valid recipient is used for policy matching so recipient-specific denies cannot be bypassed by a general allow. Its result preserves each engine's status, decision, and reasons. A policy denial, risk `BLOCK`, or engine error produces a final `BLOCK`; policy allow plus risk `WARN` remains `WARN`, never an automatic allow. Invalid wrappers are blocked with `INVALID_INPUT`, and neither engine is evaluated.

This is local decision orchestration only. It does not request human approval, connect to NEAR, sign or submit transactions, or modify files outside this project; it is not a production security boundary.

## Local Demo

From the project root, run the deterministic local demonstration:

```bash
.venv/bin/python examples/local_demo.py
```

With the included scenarios, the final decisions and risk scores are:

| Scenario | Final decision | Risk score |
| --- | --- | ---: |
| 1 NEAR transfer to a familiar, unflagged recipient | `ALLOW` | 0 |
| 11 NEAR transfer, above the 10 NEAR risk threshold | `WARN` | 30 |
| 1 NEAR transfer to a recipient explicitly marked as known malicious | `BLOCK` | 100 |

This is a deterministic, local simulation: it does not connect to the NEAR network, sign transactions, or submit transactions. It demonstrates prototype behavior only and is not evidence that real transactions are safe or protected.

### Guarded application mock

Run `.venv/bin/python examples/guarded_agent_mock.py` to see an application-shaped call site. Its placeholder callback is invoked only when the simulator returns `COMPLETED` and `ALLOW`; `WARN`, `BLOCK`, and invalid input do not reach it. The callback returns a labeled mock string, not a signature. This example uses no NEAR SDK, wallet, private key, network, or real transaction signer.

### Node/Python JSON bridge mock

Run `node examples/guarded_agent_bridge.js` for a small JavaScript-to-Python example. Node sends one bounded JSON request to the local adapter using fixed Python arguments, no shell, a 2.5-second timeout, and bounded output. The response includes the same request ID and a SHA-256 hash of the canonical intent; the mock callback runs only after both match and the policy, risk details, combined decision, and explanatory reasons agree on a structurally valid `COMPLETED` + `ALLOW`. A benign low risk score such as 15 may include an explanation and still allow; policy denial, risk `WARN`/`BLOCK`, or contradictory response fields fail closed.

This bridge accepts only a simple native `transfer` with a valid recipient and `amount_yocto` as a decimal string, plus the simulator's listed risk-context fields. An explicit `resource` must match that recipient; a missing or invalid recipient, mismatch, unsupported action, or extra transaction field is rejected before evaluation. It does not parse NEAR transaction payloads or support contract calls. It is a local demo only: no NEAR integration, network access, wallet, private key, real signing, or broadcast is used. The callback returns a `MOCK-ONLY` marker, not a signature.

#### Local red-team bridge demo

Run the deterministic, synthetic-input check from the project root:

```bash
node examples/guarded_agent_red_team_demo.js
```

Expected result: all five checks pass and the output ends with `Overall: PASS`. One fictional allowed transfer reaches the mock callback once, which returns a `MOCK-ONLY` marker. An altered recipient and an amount above the policy cap return `BLOCK`; malformed adapter JSON and an inconsistent adapter intent hash fail closed with `BRIDGE_ERROR`. None of those four cases reaches the mock callback. This local demonstration does not sign or submit transactions and does not establish that an actual signer or executor is constrained.

#### Local JSON spending policy

The JSON adapter requires an explicit local policy file selected by `SENTINEL_GUARD_POLICY_FILE`. Its strict version-1 schema is:

```json
{
  "version": 1,
  "default": "deny",
  "allowed_recipients": ["alice.near"],
  "max_amount_yocto": "20000000000000000000000000"
}
```

`allowed_recipients` is an exact, case-sensitive allow-list of valid lowercase NEAR account IDs (2–64 characters, using `[a-z0-9]+` segments separated only by `.`, `_`, or `-`); an empty list denies every recipient. `max_amount_yocto` is a canonical non-negative decimal string, compared as an exact integer in yoctoNEAR. The amount equal to the cap is permitted by policy; a greater amount is denied. The transaction `resource` must still be identical to its recipient. Unknown or duplicate policy fields, a non-`deny` default, malformed values, a missing file, or an unset policy path fail closed. To use a local policy with the bridge, set `SENTINEL_GUARD_POLICY_FILE=/absolute/path/to/policy.json` before running it. The standalone demo uses [`examples/test_policy.json`](examples/test_policy.json) only when no path is set; that file is fictional test data, not the user's spending policy. The JSON adapter does not infer or create real financial limits.

### Local NEAR testnet wallet UI

The local browser app uses the official [`@meteorwallet/sdk`](https://www.npmjs.com/package/@meteorwallet/sdk) for Meteor wallet connection, alongside the separate read-only preflight and optional fixed Testnet transfer demonstration. After installing dependencies with `npm ci`, run from the repository root:

```bash
SENTINEL_GUARD_POLICY_FILE="$PWD/examples/ui_demo_policy.json" \
SENTINEL_GUARD_EXPECTED_ACCOUNT_ID="owner-account.testnet" npm run ui
```

Open `http://127.0.0.1:4173/`. The server binds only to loopback; it serves the built `dist/` assets and does not expose the configured policy file. If the default port is occupied, set `SENTINEL_GUARD_UI_PORT` to another local port. The policy path is read only from `SENTINEL_GUARD_POLICY_FILE` and must be outside the static UI directory. `SENTINEL_GUARD_EXPECTED_ACCOUNT_ID` is required for wallet ownership verification and is the trusted account pin; the browser cannot select or override it. [`examples/ui_demo_policy.json`](examples/ui_demo_policy.json) is a public demo policy for the server's fixed `defiaudit0x.testnet` recipient and 0.1 NEAR cap; it is not a user's spending policy. The separate [`examples/test_policy.json`](examples/test_policy.json) remains bridge-test fixture data.

This Quick Start configures the demo spending policy. A native `Transfer` does not execute recipient code, so without an operator code-integrity requirement its code check is `NOT_APPLICABLE`, with no learned baseline. Account reads and final risk checks still run. Setting the baseline environment variable opts into the strict integrity policy described below; a missing or invalid required baseline still stops before RPC. Unknown history adds no points and is explicitly disclosed in results and review.

The Connect button lazily loads the SDK and requests only `near::sign_in` for `{ blockchain: "near", network: "testnet" }` after an explicit click. It does not request a function-call key, a message signature, or a transaction during sign-in. SDK initialization uses `webpage_local_storage`; the Meteor Mobile bridge and its account-transfer/new-key-transfer surfaces are disabled, and there is no auto-connect. For later gates, the UI re-reads the exact signed-in Testnet account from Meteor SDK storage; the SDK does not expose the previous connector's live wallet-account-list query.

The fixed-transfer path is separate from sign-in and requires an explicit NEP-413 proof tied to the verified Testnet account. The local development origin is `http://127.0.0.1:<port>`; the authenticated proxy origin is `https://defiaudit.loc.cc`. The server accepts only those configured application origins, derives the NEP-413 recipient from that origin, and includes the audience in the server-generated message signed by the wallet. The proxy must preserve the app's `sg_wallet_challenge` and `sg_wallet_session` cookies while removing dashboard credentials before forwarding; the temporary proxy configuration that strips every Cookie header cannot complete this session flow until that forwarding behavior is separately configured and authorized.

After verification, the route accepts only one native self-transfer from the verified account to itself for exactly `0.001` NEAR (`1000000000000000000000` yoctoNEAR). A local `ALLOW`, the exact result status/request ID/intent hash, a two-minute immutable review, and a separate second click are required; an untouched review closes automatically at its deadline. At the signing boundary, the UI rechecks the review binding and selected Testnet account, then sends one SDK `near::sign_transactions` action targeted to that account with `useFunctionCallKey: false`; the wallet must still show its own confirmation. After the request is handed to the wallet, the page cannot cancel an opened prompt and locks this fixed-transfer flow for the rest of the loaded page session. Check the wallet/Testnet outcome before reloading or trying again; reloading resets only this local UI state and does not establish what happened. The UI reads the exact Testnet account record saved by Meteor SDK, not a live wallet-account list; that record alone is not proof of current wallet ownership. The existing preflight remains read-only, and the local server's client-supplied account ID is not proof of ownership. This is a demonstration-only client-side gate, not production enforcement or a fee estimate. The SDK and wallet are third-party components and have not been audited here.

Only the unused `raw.githubusercontent.com` origin was removed from `connect-src` and `img-src`; `rpc.testnet.near.org` and every other security directive remain unchanged. No wildcard or new inline-script permission was added. UI tests mock the Meteor SDK, wallet action, policy results, and RPC responses. They do not contact Meteor or submit a transaction. **A live transfer has not been tested.** Run the UI tests with `npm run test:ui` or include them in `./scripts/verify.sh`. No public deployment is created.

### NEAR testnet read-only preflight

`examples/near_testnet_preflight.js` adds a separate read-only adapter for native NEAR transfers. It requires an already-connected [NEAR Connect](https://docs.near.org/web3-apps/tutorials/wallet-login) connector on Testnet and never calls `connect()`. Policy denial/error or invalid input stops before wallet access and RPC. After policy and any required baseline permit it, the adapter reads both accounts through fixed Testnet `status`/`view_account` calls, then evaluates risk once. The returned canonical intent includes the derived code-check record and exactly matches the Python guard hash. Missing history stays `UNKNOWN`; supplied zero and non-zero values remain distinct caller assertions.

```js
const { preflightTestnetNativeTransfer } = require("./near_testnet_preflight.js");

// `connector` is an existing NearConnector({ network: "testnet" }) instance.
// Call only after the host app has obtained the user's connection separately.
const result = await preflightTestnetNativeTransfer({
  connector,
  recipient: "alice.testnet",
  amountYocto: "1000000000000000000000000",
  context: { previous_interactions: 8, account_age_days: 400 },
});
console.log(result.status, result.guard?.decision ?? "no final guard", result.recipientCodeCheck?.status ?? "not checked");
```

An operator may retain an explicit account code-integrity requirement even for a native transfer. A configured baseline remains a trust input that must come from an independently trusted source; an observed hash is never adopted automatically. `MATCHED` means only equality with that reference. Native transfers without this requirement use `NOT_APPLICABLE`; executable contract actions remain unsupported and rejected. To require integrity, supply baseline JSON through server-side `SENTINEL_GUARD_CODE_HASH_BASELINES` (JSON text, not a path), keeping its source outside the repository:

```bash
export SENTINEL_GUARD_CODE_HASH_BASELINES="$(cat /absolute/path/to/code-hash-baselines.json)"
SENTINEL_GUARD_POLICY_FILE="$PWD/examples/ui_demo_policy.json" npm run ui
```

Each JSON array entry must contain exactly these fields and no others:

```json
[
  {
    "network": "testnet",
    "account_id": "<exact-testnet-recipient-account-id>",
    "code_hash": "<independently-verified-base58-code-hash>"
  }
]
```

The angle-bracket values are placeholders; replace them only with independently verified values. Keep configuration outside Git and browser code. When integrity is required, an invalid/missing exact-recipient baseline returns `NEEDS_REVIEW`/`UNKNOWN` before RPC, with no final guard allow. A trusted host can also set `requireCodeIntegrity: true`; false cannot disable an existing baseline setting, and browser requests cannot set this option. A changed hash still adds 50 points, including removal of code; a current contract adds 5 on this strict path. RPC/account/network failures remain `NEEDS_REVIEW`/`UNKNOWN`. The final `recipient_code_check` record is derived and hash-bound; callers cannot override it or the legacy code flags. `known_malicious` remains caller supplied.

This comparison checks the account's local `code_hash`; it does not currently inspect NEAR's global-contract fields, so a global contract can be outside this check. See [NEAR global contracts](https://docs.near.org/smart-contracts/global-contracts).

`PREPARED_NOT_SUBMITTED` means policy allowed, both account reads succeeded, code integrity was `NOT_APPLICABLE` or `MATCHED`, and final risk returned `ALLOW`. The adapter has no signing/submission path. Final `WARN`/`BLOCK` prevents preparation. RPC tests are mocked. This prototype's rules and caller-provided context are experimental; a result is neither a safety guarantee nor authorization to transact. The official [NEAR Connect repository](https://github.com/azbang/near-connect) describes the connector API; wallet connection remains a separate user interaction.

An `ALLOW` from this prototype is not a policy approval or authorization for a real transfer. The example policy is only test data, and caller-provided risk context and the prototype's risk heuristics are experimental.

## Current limitations

The Python simulator expects the caller to provide a decoded transaction dictionary and an in-memory policy engine; the bounded JSON adapter separately loads the explicitly selected local policy described above. The preflight adapter remains read-only and does not sign or submit. Only the separate browser demonstration can request the one fixed Testnet self-transfer after its review and second click. The system does not parse or independently verify the wallet's signed transaction, estimate transaction fees, audit the third-party executor, or establish production security. The demo's client-side checks are not a guarantee that the wallet executor follows them.


## License

This project is licensed under [GPL-3.0-only](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party license details. The `@meteorwallet/sdk` license attribution is inferred from the upstream `v3.24.1` tag pending confirmation from the publisher.
