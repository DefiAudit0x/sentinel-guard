# Sentinel Guard — Meteor Alternative (Testnet prototype)

A payment-attempt safety layer for NEAR that does **not** rely on any
wallet-side at-most-once guarantee. It records every attempt in a durable
local ledger before dispatch, anchors ledger checkpoints to three external
append-only authorities, and reconciles outcomes from independent RPC
endpoints. Ambiguous outcomes stay `UNKNOWN` and are never retried
automatically.

## Status

- **NO-GO / NOT SELLABLE.** This is a proven-on-Testnet prototype, not a
  commercial product.
- **Stage 2 remains blocked.**
- **Testnet only.** Mainnet accounts are rejected in code.
- Parked until a committed client or dedicated funding exists.

## Design (Direction D)

- Use the existing owner-controlled Testnet account; no new-key generation
  and no reliance on a wallet at-most-once guarantee. Destination-key
  migration is deferred until a supported guarantee exists.
- Write-before-dispatch: an attempt is reserved and committed to the
  SQLite ledger (WAL, `synchronous=FULL`) before any wallet prompt.
- **UNKNOWN never retry:** timeout, lost response, sender error, unbound
  receipt, or crash after dispatch moves the attempt to `UNKNOWN`. Only
  fully bound evidence from two independent RPC endpoints resolves it to
  `CONFIRMED` or `NOT_EXECUTED`; a bare transaction-not-found never proves
  `NOT_EXECUTED`. A fresh attempt after `NOT_EXECUTED` requires a recorded
  single-use operator decision.
- B03 anchoring: hash-chained ledger checkpoints are published to three
  separate Object Lock (COMPLIANCE, 365-day retention) authorities —
  checkpoint, witness, audit — with exact-version pinning and readback.
  The wallet prompt is released only after all three anchor successfully.
  Rollback, tampering, forks, duplicates, or delete markers fail closed
  into a recovery hold.
- The service never signs, broadcasts, or holds keys. The owner signs once
  in their own wallet; the returned transaction hash is treated as an
  unverified claim until bound evidence confirms it.

See `DESIGN.md` for the full design and honest gap list.

## Layout

- `meteor_alternative.py` — durable attempt ledger and state machine
- `rpc_reconciliation.py` — dual-endpoint reconciliation adapter
- `live_transport.py` — read-only NEAR RPC transport (broadcast refused)
- `service.py` — framework-free service API
- `http_api.py` — loopback-only HTTP API + English UI at `GET /ui`
- `ui.html` — single-file UI, inline only, strict CSP
- `b03_anchor.py` — checkpoint anchoring and restore verification
- `b2_transport.py` — SigV4 object-storage transport, no delete API
- `deploy/` — hardened systemd install package (loopback only)
- `test_*.py` — full test suite, mocked transports

## Run the tests

Python 3.12+, standard library only:

```sh
python3 -B -m unittest discover -s . -p 'test_*.py'
```

101 tests, all mocked; no network, wallet, or credentials required.

## Evidence (2026-12-19)

- One owner-signed Testnet trial: 0.0001 NEAR from the account to itself,
  transaction `HCQQGenTPKt6YUSHgoeDx6KfEBFs5Meha6L28hWmih3X`, reconciled
  **CONFIRMED** on two independent RPC endpoints with all binding checks
  passing (signer, recipient, amount, nonce, access key, single Transfer).
- Service deployed loopback-only on a private server (systemd, bearer
  token generated on the server, never published); 101/101 tests passing
  there, unauthenticated requests rejected.
- First live B03 checkpoint (sequence 1, empty ledger) anchored to all
  three authorities: exactly one write per authority, exact-version
  readback identical, COMPLIANCE retention 365 days, restore
  verification OK.

## Limitations (honest)

- **No at-most-once guarantee.** The design prevents automatic retries and
  detects ambiguity; it cannot make a wallet send exactly once.
- RPC endpoint independence is operator-level only; shared upstream
  infrastructure cannot be ruled out externally.
- No TLS and no user-auth model: a single shared bearer token, so the API
  is loopback-only behind an SSH tunnel.
- Wallet signing is manual; there is no deep-link or signing integration.
  A wallet that rebuilds the transaction with a different nonce fails
  closed to `UNKNOWN`.
- Anchoring proves checkpoint publication, retention, and linkage — not
  payment execution, clock trust, or snapshot completeness.
- `UNKNOWN` can remain unresolved indefinitely by design; that is the
  safe failure mode, not a bug.
