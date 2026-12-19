# Sentinel Meteor-alternative — server deployment package

Prepared locally 2026-12-19. **Not deployed by this package.**
Owner approved local server deployment + live B2 wiring; deployment
itself is a separate server-side step (Sol on the server).

Status stays **NO-GO / NOT SELLABLE**, Stage 2 blocked. Testnet
only. This service never signs or broadcasts; the owner signs once
in his own wallet. UNKNOWN is never auto-retried.

## What gets installed

- `/home/ubuntu/sentinel-meteor-alt/app/` — stdlib-only Python
  modules + `ui.html` (no venv, no pip).
- `/home/ubuntu/sentinel-meteor-alt/data/` (0700) — SQLite ledger.
- `/home/ubuntu/sentinel-meteor-alt/sentinel.env` (0600) — bearer
  token **generated on the server** by `install.sh`, never printed,
  never in this package or chat; anchor mode + B2 credential paths.
- `sentinel-meteor-alt.service` — systemd, hardened
  (`NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`,
  `ProtectHome=read-only`, `ReadWritePaths` = data dir only,
  `User=ubuntu`), binds **127.0.0.1:4187 only**.

Untouched by design: the existing Sentinel Guard service and its
existing Sentinel Guard proxy (KEEP),
all other services. No reboot. No proxy/public exposure change in
this package.

## Access (no public exposure)

The API has no TLS and no user-auth model (single shared token),
so it must stay loopback-only. Reach it via SSH tunnel:

```
ssh -L 4187:127.0.0.1:4187 ubuntu@<server>
# then open http://127.0.0.1:4187/ui
```

or through the existing authenticated dashboard host only if that
is separately approved and configured — not part of this package.
Read the token on the server from `sentinel.env`; never paste it
in chat. The UI keeps it in page memory only.

## Before installing (Sol, on the server)

1. Locate the three least-privilege B2 credential files installed
   earlier (checkpoint record is under
   `/home/ubuntu/.sentinel-checkpoints/`; witness/audit key paths
   must be found on the server — they are not known locally).
   Verify each: regular file, not a symlink, owner `ubuntu`,
   mode `600`. Verify each key is bucket-restricted to its bucket
   (`defiaudit-sentinel-checkpoints` / `-witness` / `-audit`) with
   only list/read/write + retention-read capabilities, no
   delete/bypass. If a key cannot be located or verified, STOP —
   do not create new keys or use a master key without owner
   approval.
2. Confirm port 4187 is free: `ss -ltn 'sport = :4187'`.
   Collision = stop and report; never kill the other process.
3. Copy this whole directory to the server, verify
   `sha256sum -c deploy/MANIFEST.sha256` from its root.
4. Run the offline suite on the server first:
   `python3 -B -m unittest discover -p 'test_*.py'` — expect all
   pass, no network in tests.

## Install

```
./deploy/install.sh \
  --checkpoint-cred /path/to/checkpoint-cred.json \
  --witness-cred    /path/to/witness-cred.json \
  --audit-cred      /path/to/audit-cred.json
```

Idempotent. Refuses: missing/unsafe credential files, port in use
by another process, existing install differing from the package,
anchor-mode mismatch with an existing env file. `--local-only`
exists for smoke tests only: health/status then carry a loud
LOCAL-ONLY warning and wallet prompts are released **without**
B03 anchoring — do not use it for a real trial.

In `b03` mode the service fails closed: missing/unsafe credential
files = refuses to start; anchoring failure at reserve time =
HTTP 502 with a stable code, wallet prompt withheld, attempt held
PENDING, payment never auto-retried.

## Verify after install

1. `systemctl status sentinel-meteor-alt` — active, no restarts.
2. `curl -s http://127.0.0.1:4187/healthz` —
   `{"anchor_mode": "b03", "status": "ok"}` (no warning field).
3. `curl -s -o /dev/null -w '%{http_code}' \
   http://127.0.0.1:4187/attempts/x` — `401`.
4. `ss -ltn 'sport = :4187'` — bound to `127.0.0.1` only.
5. Existing Sentinel Guard + proxy still healthy (unchanged).
6. First anchored reserve is the live B2 proof: checkpoint seq 1
   must appear exactly once in each of the three buckets with
   COMPLIANCE retention; a duplicate version or delete marker on
   any checkpoint key = HOLD, stop and report.

## Abort / rollback

```
sudo systemctl disable --now sentinel-meteor-alt
sudo rm /etc/systemd/system/sentinel-meteor-alt.service
sudo systemctl daemon-reload
```

Data (`data/`, `sentinel.env`) is kept for audit; delete only on
explicit owner instruction. Rollback never deletes B2 checkpoint
objects (Object Lock compliance; the client has no delete API).

## Risks / honest limits

- Endpoint independence (RPC and B2 authorities) is
  operator-level only; production trust unproven.
- Anchoring proves checkpoint publication/retention/linkage, not
  payment execution or at-most-once.
- Single shared token, no TLS: loopback + SSH tunnel only.
- Wallet may rebuild the tx with a different nonce: binding then
  fails closed to UNKNOWN.
- B2 conditional PUT is unsupported; safety rests on exact-version
  pinning + complete inventory + fail-closed duplicates (condition
  4 PASS basis), not on atomic create-if-absent.
