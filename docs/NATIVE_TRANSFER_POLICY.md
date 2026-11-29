# Native Transfer policy and implementation rationale

This change applies to the existing native NEAR `transfer` adapter and fixed
Testnet self-transfer review. A native `Transfer` credits balance; it does not
execute recipient WASM. The code-mutation threat applies to contract execution,
or to an explicitly requested account code-integrity invariant. Requiring an
approved code baseline for every native transfer conflated those policies.

For a native transfer without an operator code-integrity requirement, preflight
still validates Testnet and reads both accounts. It records the observed local
code hash with `status: NOT_APPLICABLE` and `baselineHash: null`. It neither learns
a baseline nor claims that code is unchanged or safe. Recipient contract code
alone contributes no execution-risk points on this path.

An existing `SENTINEL_GUARD_CODE_HASH_BASELINES` setting retains the strict policy,
including malformed or empty configuration failing closed. A trusted host may
also set `requireCodeIntegrity: true` to require a baseline even if none is set.
The browser cannot set this option. The strict path retains missing-baseline
`UNKNOWN`/`NEEDS_REVIEW`, exact matching, and 50-point code-change blocking,
including removal of code. Contract calls and additional actions remain
unsupported and rejected before RPC; this exception must not be reused to enable
them. The core simulator's existing explicit code-change signals remain strict.
Setting `requireCodeIntegrity: false` cannot disable an existing baseline setting.

Missing `account_age_days` and `previous_interactions` remain absent from the
canonical request. The scorer reports `UNKNOWN` with a null value and awards no
points for either. Supplied integers are reported as `PROVIDED_ZERO` or
`PROVIDED_NONZERO`, with the exact value. These names deliberately do not claim
independent verification: callers must obtain evidence from reliable account
creation/history records before entering known values. The UI has no history
verifier. An absent field, an established zero supplied by the operator, and an
established non-zero supplied by the operator remain distinct; explicit null,
boolean, negative, and fractional inputs remain invalid. Existing points and
reasons for supplied age below seven days and zero interactions are preserved.
Unknown history is a disclosed limitation, not evidence of an adverse fact.

The final canonical intent includes `transaction.recipient_code_check`: status,
network, exact account, observed hash, and baseline hash (or null). Conflicting
legacy code flags and malformed/contradictory code-check records fail closed.
The adapter returns the same intent evaluated and hashed by Python. Browser
review hashes and freezes it, binds its hash to the fixed signing parameters,
and revalidates that binding before signing and during outcome verification.
Final Testnet transaction verification compares the on-chain transfer against
that review; it does not claim to verify historical reputation or account code
through a transaction response.

Policy allow-list/cap, malicious-recipient blocking, adverse-history scoring,
Testnet checks, account/balance checks, review expiry/lifecycle, exact fixed
parameters, explicit clicks, wallet confirmation, and one-attempt behavior remain
in effect. No baseline or account history is populated by this change. Testing
uses isolated fixtures and mocked RPC/wallet objects; no live wallet prompt,
signature, or transaction is part of implementation or verification.
