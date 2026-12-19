# Meteor Alternative Prototype — Sentinel Guard (2026-12-19)

Owner order 2026-12-16: "لا ننتظر 31 نبدأ من الان" — do not wait for a Meteor
reply on issue #47; start the alternative now. This is an isolated, offline
prototype. It makes **no** wallet, signing, network, deploy, commit, or push
calls, and contains no secrets.

## Direction D (unchanged)

- Use the existing owner-controlled Testnet account `defiaudit0x.testnet`.
- Do **not** depend on Meteor new-key generation.
- Do **not** depend on any at-most-once guarantee from Meteor (none was ever
  confirmed; issue #47 silence is not confirmation).
- Destination-key migration is deferred until a supported at-most-once
  guarantee exists.

## Core rule

> Any ambiguous outcome is `UNKNOWN`, and `UNKNOWN` is **never**
> automatically retried.

Only independently verified evidence (in production: RPC transaction-status
lookup by hash and/or account-state check; **mocked** in this prototype) can
resolve `UNKNOWN` to `CONFIRMED` or `NOT_EXECUTED`. Even `NOT_EXECUTED`
does not auto-retry: a new attempt requires an explicit, recorded operator
decision and gets a fresh attempt ID.

## Design

### Intent and idempotency
An *intent* is the canonical tuple
`(account, recipient, amount_yocto, expected_nonce, access_key, purpose)`.
Its idempotency key is `SHA-256` of the canonical JSON encoding. Creating
the same intent twice is denied (`DuplicateIntent`), so a resubmitted form,
a double click, or a replayed request cannot create a second logical
operation.

### Durable attempt ledger (SQLite)
- WAL journal, `synchronous=FULL`, foreign keys on.
- `intents` table: one row per idempotency key.
- `attempts` table: one row per attempt, with state, recorded tx hash,
  evidence JSON, and timestamps.
- `operator_decisions` table: append-only record of operator approvals.
- A partial unique index guarantees at most one *active* attempt
  (`RESERVED`/`PENDING`/`UNKNOWN`/`HELD`/`CONFIRMED`) per intent at the
  database level, not just in application code.

### Write-before-dispatch reservation
`reserve_attempt()` durably inserts a `RESERVED` attempt **before** any
dispatch is possible. `dispatch()` first transitions the attempt to
`PENDING` and commits, and only then invokes the (mocked) sender. There is
therefore no window in which an effect can happen without a durable local
record that it may have happened.

### State machine

```
RESERVED --dispatch--> PENDING --matching receipt--> CONFIRMED
                          |
                          +-- timeout / lost response / crash / bad receipt --> UNKNOWN
RESERVED --crash/restart--> HELD        (never auto-dispatched)
PENDING  --crash/restart--> UNKNOWN     (never auto-retried)
UNKNOWN  --matching evidence--> CONFIRMED
UNKNOWN  --matching not-executed evidence--> NOT_EXECUTED
NOT_EXECUTED --recorded operator decision--> (new RESERVED attempt, fresh ID)
CONFIRMED --any new attempt--> DENIED (replay denial)
```

### Crash recovery
On open, `recover()` scans for `RESERVED`/`PENDING`/`UNKNOWN` attempts:
`RESERVED` becomes `HELD`, `PENDING` becomes `UNKNOWN`, `UNKNOWN` stays.
Recovery never dispatches, never retries, and returns the held attempts so
an operator (or reconciliation) must deal with them explicitly.

### Reconciliation evidence binding
Evidence must bind **all** of: tx hash (if one was recorded), account,
recipient, amount, expected nonce, and access key, plus a status
(`CONFIRMED` or `NOT_EXECUTED`) and, for `NOT_EXECUTED`, the checked block
height. Any missing field, wrong type, or mismatch is malformed/mismatched
evidence: the attempt stays `UNKNOWN` (fail-closed). Evidence is stored
verbatim in the ledger when it resolves an attempt.

### Concurrency
Reservation runs under `BEGIN IMMEDIATE` and the partial unique index.
Concurrent reservations for one intent produce exactly one winner; losers
get `DuplicateAttempt`.

## What this does NOT guarantee (honest limits)

- **No at-most-once execution on-chain.** If a transaction was actually
  submitted and later evidence wrongly says `NOT_EXECUTED`, an operator
  could approve a second attempt and the effect could happen twice. The
  prototype only guarantees the *local* discipline: no automatic retry,
  no silent second attempt, everything recorded.
- **RPC reconciliation adapter added 2026-12-19** (`rpc_reconciliation.py`,
  design input from gpt-6-astra via JarvisAI in
  `rpc-reconciliation-astra-2026-12-19.md`, abstract question only).
  Transport is injected; adapter tests are mocked. **Live wiring checked
  2026-12-19** (`live_transport.py`, `run_live_rpc_check.py`,
  `live-rpc-check-2026-12-19.json`): two public testnet endpoints,
  `rpc.testnet.near.org` (NEAR) and `test.rpc.fastnear.com` (FastNEAR,
  a different operator; independence is operator-level only — shared
  upstream/backend cannot be ruled out from outside, so production
  trust remains unproven). Both reported chain_id `testnet`, same
  genesis hash, not syncing, account `defiaudit0x.testnet` exists with
  1 FullAccess key, finalized heights within ~18 blocks. A synthetic
  UNKNOWN (nonexistent tx hash, reference = current finalized height)
  through the adapter with live transports stayed UNKNOWN: tx unknown
  on both endpoints, expiry boundary not passed. Live caveat: stdlib
  urllib in this environment truncated large (~12.8KB) `block` and
  sometimes `genesis_config` responses (curl fetched them whole), so
  the adapter falls back to `view_account` finality=final block_height
  for finalized height; truncation fails closed, never open.
  `transaction_validity_period` read live from genesis_config: 86400.
  Rules: CONFIRMED only on unanimous FINAL success binding
  signer/recipient/amount/nonce/key; NOT_EXECUTED only on unanimous
  finalized on-chain failure, or the strict negative rule (tx unknown on
  ≥2 endpoints, finalized height past reference+validity expiry,
  access-key nonce unconsumed, chain match, none syncing). A bare
  not-found never proves NOT_EXECUTED. Even the strict rule is a
  conservative RPC-based conclusion, not a cryptographic proof of absence
  (pruned history / shared-backend endpoints can still mislead).
- **Wallet integration is payload-only.** One owner-signed Testnet trial
  completed 2026-12-19 under exact approved scope (0.0001 NEAR self-
  transfer via Meteor in Kiwi, FINAL on both endpoints, ledger
  CONFIRMED; `trial-2026-12-19-result.json`). That proved the loop once;
  it is not product wallet integration. The service layer below never
  signs or broadcasts: it returns a wallet_prompt payload and the owner
  signs in his own wallet. A wallet that rebuilds the transaction with
  a different nonce/validity anchor breaks the binding — reconciliation
  then fails closed to UNKNOWN, it does not adapt.
- **Single-host ledger.** SQLite on one disk: host loss, disk rollback, or
  a restored stale backup can lose attempt records. Production needs the
  B03 checkpoint/witness/audit authorities, not this file alone.
- **Operator is trusted.** A recorded operator decision can authorise a new
  attempt after `NOT_EXECUTED`; the prototype records who/why but cannot
  judge whether the decision was correct.
- **Stage 2 remains blocked** and the product remains **NO-GO /
  NOT SELLABLE**. This prototype changes none of that; it is design +
  offline proof of the attempt discipline only.

## Files

- `meteor_alternative.py` — prototype module (stdlib only).
- `test_meteor_alternative.py` — unittest suite, mocked sender/evidence.
- `rpc_reconciliation.py` — read-only NEAR RPC reconciliation adapter,
  injected transport, fail-closed (2026-12-19).
- `test_rpc_reconciliation.py` — mocked-transport tests (2026-12-19).
- `rpc-reconciliation-astra-2026-12-19.md` — verbatim Astra design input.
- `live_transport.py` — stdlib urllib HTTPS read-only JSON-RPC transport
  (no redirects, size cap, strict JSON, ≤1 read-only retry).
- `test_live_transport.py` — mocked transport tests.
- `run_live_rpc_check.py` — live read-only check, writes evidence JSON.
- `live-rpc-check-2026-12-19.json` — live evidence (keys truncated).
- `service.py` — framework-free service layer (2026-12-19).
- `test_service.py` — mocked-transport service tests.
- `http_api.py` — isolated loopback HTTP layer over the service (2026-12-19).
- `test_http_api.py` — real loopback HTTP tests, mocked RPC transports.
- `integration-astra-2026-12-19.md` — verbatim Astra design input.
- `b03_anchor.py` — B03 checkpoint/witness/audit anchor binding,
  mocked transports (2026-12-19).
- `ui.html` — single-file local UI (English only), served at `GET /ui`
  by `http_api.py` (2026-12-19).
- `test_ui.py` — UI shell/CSP/auth-gating tests (2026-12-19).
- `test_b03_anchor.py` — mocked-authority anchor tests.
- `b03-binding-astra-2026-12-19.md` — verbatim Astra design input.
- `trial-2026-12-19-*.json` — signed trial state/result evidence.
- `DESIGN.md` — this file.

## Service layer (2026-12-19, `service.py`)

Framework-free integration module wrapping ledger + RPC adapter.
Design input: `integration-astra-2026-12-19.md` (gpt-6-astra via
JarvisAI, abstract question only, no project code sent).

- `create_intent(account, recipient, amount_yocto, purpose,
  idempotency_key=None)`: testnet-only validation (mainnet rejected,
  Direction D account enforced), amount bounds (positive, ≤10 NEAR),
  purpose bounds. Identical fields = duplicate denied; same
  idempotency key + same fields returns original, different fields =
  `IDEMPOTENCY_CONFLICT`. Nonce/key are attempt bindings discovered at
  preflight, not intent identity.
- `preflight_and_reserve(intent_id, transports)`: ≥2 endpoints,
  read-only checks (chain testnet, not syncing, genesis/validity
  agreement, exactly one identical FullAccess key + nonce agreement,
  balance covers amount + 0.01 NEAR gas headroom). Any disagreement
  aborts **before** reservation, intent stays usable. On success:
  ledger intent binds expected nonce/key, attempt RESERVED→PENDING
  committed, wallet_prompt payload persisted and returned (network,
  from/to, amount NEAR + yocto, single Transfer, expected nonce,
  reference/expiry heights, abort conditions). Repeated call while
  unresolved returns the existing attempt/payload — never a second
  reservation. Payload only; service never signs.
- `submit_tx_hash(attempt_id, hash)`: unverified claim; same hash
  idempotent, different hash = `HASH_CONFLICT`, original preserved.
- `reconcile(attempt_id, transports)`: adapter rules unchanged;
  CONFIRMED/NOT_EXECUTED only on bound unanimous evidence, otherwise
  UNKNOWN. Repeatable, read-only, never retries the payment.
- `operator_decision(attempt_id, operator, reason)`: only after
  verified NOT_EXECUTED; single-use successor authorization consumed
  atomically by the next reservation. Never replaces chain evidence.
- `status(attempt_id)`: safe view (state, amounts, tx hash, next
  actions incl. `do_not_pay_again`); no keys, endpoints, or raw errors.
- Typed errors with stable codes; all fail-closed. UNKNOWN is never
  auto-retried anywhere in the service.
- Tests `test_service.py` (mocked transports): happy loop to
  CONFIRMED, preflight disagreement/wrong-chain/single-endpoint abort
  with no reservation, duplicate/idempotency, repeated preflight,
  hash idempotent/conflict, UNKNOWN stays UNKNOWN across reconciles,
  NOT_EXECUTED operator gate + fresh attempt, validation rejections,
  status hygiene, 8-thread concurrent reserve = one attempt.
  Full suite 55/55 twice (42 prior + 13 service).

Remaining gaps unchanged: no at-most-once guarantee, endpoint
independence operator-level only, single-host ledger (needs B03
authorities), wallet may mutate reserved fields (fails closed),
indefinite UNKNOWN is possible by design. Stage 2 blocked;
NO-GO / NOT SELLABLE unchanged.

## HTTP layer (2026-12-19, `http_api.py`)

Stdlib-only (`http.server`) isolated local HTTP API over `service.py`.
No fresh Astra review: the prior integration review already covered
API/idempotency/error semantics; HTTP hardening here is standard.

- Routes: `POST /intents`, `POST /intents/{id}/preflight-reserve`,
  `POST /attempts/{id}/tx-hash`, `POST /attempts/{id}/reconcile`,
  `POST /attempts/{id}/operator-decision`, `GET /attempts/{id}`,
  `GET /healthz` (open, returns only `{"status":"ok"}`).
- Loopback-only by default (`127.0.0.1`); non-loopback bind refused
  unless explicit `allow_unsafe_non_loopback` flag. Rationale: no TLS
  and no user auth model — exposing this payment-attempt control
  surface beyond loopback would put only a single shared token between
  the network and reserve/hash/reconcile/operator actions.
- Auth: bearer token from `SENTINEL_HTTP_TOKEN` env var only, never
  hard-coded or logged (request logging disabled), constant-time
  compare. Missing/empty token = server refuses to start.
- Strict JSON: content-type check, 16 KiB body cap, unknown fields
  rejected, malformed JSON typed error, `amount_yocto` int or decimal
  string (float/bool rejected). `Idempotency-Key` header maps to
  service idempotency semantics.
- Errors: stable codes mapped from service typed errors to HTTP
  status with generic messages; no stack traces, raw RPC errors,
  keys, endpoint names, or tokens in responses. No CORS headers.
  Basic per-IP rate limit (120/min).
- Transports injected for tests; `build_live_transports()` production
  wiring builds read-only live transports and is not invoked in tests.
- Tests `test_http_api.py`: real loopback HTTP on ephemeral port,
  mocked RPC — healthz, auth, full loop to CONFIRMED,
  duplicate/idempotency, UNKNOWN stays UNKNOWN, strict-JSON guards,
  404/405, error hygiene, non-loopback and missing-token refusal.
  Full suite 66/66 twice (55 prior + 11 HTTP).

Remaining gaps: no TLS, no user auth model (single shared token),
single-host ledger needs B03 authorities, endpoint independence
operator-level only, no at-most-once guarantee. Stage 2 blocked;
NO-GO / NOT SELLABLE unchanged.

## B03 anchor binding (2026-12-19, `b03_anchor.py`)

Binds the attempt ledger to the three B03 authorities
(checkpoint/witness/audit). Design input:
`b03-binding-astra-2026-12-19.md` (gpt-6-astra via JarvisAI, abstract
question only, no project code sent). **Mocked transports only here:**
no live B2 calls, no credentials. The live buckets/keys exist on the
server (condition 4 PASS, local acceptance 2026-12-14, production
deferred); wiring this client to them is a separate server-side step.

- Canonical snapshot: deterministic, bounded serialization of
  intents/attempts/operator_decisions/service_intents (sorted,
  integer-microsecond timestamps, domain-separated SHA-256).
  Hash-chained checkpoints bind ledger_id, seq, prev_digest,
  snapshot_digest, counts, injected-clock created_at.
- Exact-version pinning modeled per authority: publish returns a
  version id, readback is by exact version only (never "latest"),
  inventory must show exactly one version and no delete marker,
  retention must be COMPLIANCE with retain-until covering policy
  (365 days). Duplicate version, delete marker, retention mismatch,
  or readback mismatch = HOLD with stable reason codes
  (`ANCHOR_DUPLICATE_VERSION`, `ANCHOR_DELETE_MARKER`,
  `ANCHOR_RETENTION_MISMATCH`, `ANCHOR_DIGEST_MISMATCH`, ...).
- Write-before-authorize guard
  (`guarded_preflight_and_reserve`): reserve PENDING, anchor the
  snapshot to all 3 authorities, only then release the wallet prompt
  (with anchor seq/digest/pins). Any authority failure withholds the
  prompt; the attempt stays PENDING (held) and the payment is never
  auto-retried. Callers must use the guard, not the raw service
  method, for the guarantee to hold.
- Idempotent republish: same seq+digest adopts the existing exact
  version (no second PUT — on versioned stores a retry PUT would
  itself create a duplicate version). The pending checkpoint is
  persisted locally before publication so retries reuse identical
  bytes; a ledger change after partial publication is a fork HOLD,
  never a silent new digest at the same seq. Conflicting digest at
  the same seq = HOLD.
- Restore verification (`verify_restore`): all three authorities'
  chains must be contiguous, linked, identical; local ledger behind
  the anchored head (`LOCAL_BEHIND_HEAD`, rollback/stale restore),
  ahead (`LOCAL_AHEAD_OF_HEAD`, unanchored records), digest mismatch
  at head seq (tampering), fork across authorities, missing/down
  authority, or stale head all HOLD fail-closed. Clean restore
  passes only on exact head snapshot match.
- What anchoring proves: checkpoint bytes + sequence linkage were
  published and retained by the checked authorities. It does NOT
  prove payment execution/non-execution/at-most-once, authority
  operational independence, clock trust, or snapshot completeness
  (a writer omitting records before snapshotting is not detected).
- Tests `test_b03_anchor.py` (mocked authorities): snapshot
  determinism/sensitivity, happy 3/3 anchor + readback, idempotent
  republish, one-authority-down partial + recovery without
  duplicates, duplicate version/delete-marker hold, retention
  mismatch hold, conflicting-digest hold, restore clean/rollback/
  tamper/ahead/stale/missing/fork, guard withholds prompt on anchor
  failure and releases on success with exactly one attempt.

Remaining gaps: live B2 wiring on the server with the installed
least-privilege keys (not done here), cross-host authority
independence/trust unproven in production, single-host ledger still
needs the anchored authorities to mean anything, no at-most-once
guarantee. Stage 2 blocked; NO-GO / NOT SELLABLE unchanged.

## Local UI (2026-12-19, `ui.html` + `GET /ui`)

Single-file, English-only operator console served by `http_api.py` on
the same loopback server. Owner correction 2026-12-19: English only,
no Arabic, no RTL. Not deployed; wallet integration stays manual
(owner signs once in his own wallet; Muse never signs).

- Page shell at `GET /ui` is public on loopback like `/healthz`,
  because a browser navigation cannot attach a bearer header. The
  shell contains no data and no secrets; every API route it calls
  (`/intents`, preflight-reserve, tx-hash, reconcile,
  operator-decision, status) still requires the bearer token, and
  tests prove unauthenticated calls get 401.
- Inline CSS/JS only, zero external resources (no CDN, fonts, or
  images). Strict CSP computed per response with SHA-256 hashes of
  the exact inline style/script blocks: `default-src 'none'`,
  hashed `style-src`/`script-src` (no `unsafe-inline`),
  `connect-src 'self'`, `img-src data:`, `base-uri 'none'`,
  `form-action 'none'`, `frame-ancestors 'none'`. Plus `no-store`,
  `nosniff`, `Referrer-Policy: no-referrer`, no CORS headers.
- Token entered in a password field and kept in page memory only —
  never localStorage/sessionStorage/cookies; gone when the tab
  closes. Documented in the UI itself.
- Screens: token, create intent (account fixed `defiaudit0x.testnet`
  read-only, recipient, amount in NEAR converted to yocto with
  BigInt, purpose), preflight-reserve showing the full wallet prompt
  payload with abort conditions prominent, tx hash submit,
  reconcile + status with state badge
  (PENDING/UNKNOWN/CONFIRMED/NOT_EXECUTED/HELD), a red
  do-not-pay-again warning on UNKNOWN (and HELD), and an operator
  decision form enabled only after NOT_EXECUTED (server enforces the
  same gate). Amount validation mirrors the service cap (positive,
  at most 10 NEAR, at most 24 decimal places).
- Honest banners on the page: Testnet only, NO-GO / NOT SELLABLE,
  Stage 2 blocked, UNKNOWN never retried, Muse never signs, owner
  signs in his own wallet, one attempt only.
- Accessible/mobile-friendly: labels on every field, aria-live log
  and status, focus outlines, 44px touch targets, single-column
  layout on small screens.
- Tests `test_ui.py`: English-only (no Arabic codepoints, no RTL),
  no external URLs/resources, token never persisted, required
  warnings/screens/endpoints present, operator button disabled until
  NOT_EXECUTED, shell served without token and contains no secret,
  CSP strict with matching inline hashes, API routes still 401
  without/with wrong token, `POST /ui` 405.
  Full suite 87/87 twice (79 prior + 8 UI).

Remaining gaps: no TLS, no user auth model (single shared token),
UI is a local shell only (not deployed, no wallet deep-link/signing
integration — signing stays manual in the owner's wallet), live B2
wiring on the server still not done, endpoint independence
operator-level only, no at-most-once guarantee. Stage 2 blocked;
NO-GO / NOT SELLABLE unchanged.

## Deployment package (2026-12-19, prepared locally, NOT deployed)

Owner approved local server deployment + live B2 wiring. This step
prepares the package only: no server access, no credentials, no
deploy/commit/push from here.

- `b2_transport.py` — stdlib SigV4 S3 client for B2 implementing the
  AnchorClient transport interface. Endpoint pinned to
  `s3.us-east-005.backblazeb2.com`; bucket allowlist = the three
  Sentinel buckets only; credentials only from a protected file
  (regular, non-symlink, owner-only, mode 0600 or stricter), redacted
  everywhere; Content-MD5 on every PUT (B2 Object Lock requirement,
  live-learned 2026-12-13); exact-version reads only; retention read
  back and validated upstream; **no delete method exists**.
- `http_api.py` wiring: env config (`SENTINEL_DB_PATH`,
  `SENTINEL_PORT` default 4187, `SENTINEL_ANCHOR_MODE=b03|local-only`,
  `SENTINEL_B2_*_CRED` paths, `SENTINEL_LEDGER_ID`). In b03 mode the
  reserve route uses `guarded_preflight_and_reserve`: anchoring
  failure = HTTP 502, wallet prompt withheld, attempt held.
  Missing/unsafe B2 credentials in b03 mode = refuse to start
  (fail-closed, no silent downgrade). Local-only mode is explicit
  and loud: `/healthz`, status, and wallet prompts carry
  `anchor_mode: local-only` plus a LOCAL-ONLY warning.
- `deploy/` — `install.sh` (idempotent; refuses port-4187 collision,
  differing existing install, unsafe/missing credential files,
  anchor-mode mismatch; generates the bearer token on the server
  into a 0600 env file, never prints it; health-checks loopback,
  anchor mode, 401 auth gate, UI), hardened
  `sentinel-meteor-alt.service` (loopback 127.0.0.1:4187,
  `ProtectSystem=strict`, `ReadWritePaths` data dir only,
  `User=ubuntu`), `README-DEPLOY.md` (pre-install checks incl.
  locating/verifying the three server-side B2 key files, SSH-tunnel
  access only, verification, abort/rollback), `MANIFEST.sha256`.
  Existing Sentinel Guard service/proxy untouched; no reboot; no
  public exposure or proxy change in this package.
- Tests `test_b2_transport.py` + `test_deploy_wiring.py` (mocked
  S3/RPC): signing shape, Content-MD5, version pinning, duplicate/
  marker inventory, retention parse + fallback, credential-file
  refusals, bucket allowlist, no delete API, AnchorClient over mock
  B2, HTTP full loop mocked B2+RPC to CONFIRMED, anchor failure
  withholds prompt, local-only warnings, fail-closed env config,
  deploy package static checks + manifest verification.

Remaining: actual server install by Sol (locate/verify witness/audit
key files first), first live anchored reserve as B2 proof, TLS/user
auth, endpoint independence production trust. Stage 2 blocked;
NO-GO / NOT SELLABLE unchanged.
