# Sentinel Guard deployment preparation, December 3, 2026

**PREPARATION ONLY. Deployment, activation, rollback, proxy reload, and application
restart require separate, explicit owner authorization. None was executed.**

Corrective verification and read-only live comparison completed on December 3,
2026. The live comparison at 01:03:44 UTC found no drift from the earlier recorded
hybrid baseline. The candidate described here is an uncommitted working-tree
snapshot; it is not the live deployment. All deployment and rollback commands
below are future procedures and must not be run under preparation authorization.

## Release gates

1. Obtain separate owner authorization for the exact source overlay, generated
   build, server-only override, protected Caddy addition, and service restart.
   Any source, dependency, build, live-baseline, or preparation-artifact drift
   invalidates this freeze and requires review and fresh verification.
2. Before activation, confirm the current hybrid release remains intact, freeze
   its entire existing `dist/`, and verify every baseline fingerprint below.
3. The public matcher addition is now exact and tested in isolated Caddy 2.11.9;
   it is still unapplied. The current live backend still lacks the account pin.
   Activation must include both the server runtime assignment and the route change.
4. Authenticated public behavior remains unverified in this preparation. An owner
   must separately authorize the relevant authenticated checks; local auth stubs
   and public 401 responses cannot establish authenticated routing. A genuine
   Meteor proof/session round trip is also unverified and is outside this runbook.
5. GitHub push remains owner-managed. No remote fetch, credential handling,
   authentication attempt, commit, or push was performed.

Resolved candidate blockers: `/api/wallet/config` now returns exactly
`{"network":"testnet"}` after server-side pin-readiness validation. The trusted
expected-account pin remains server-side; the frontend has no `expectedAccountId`
configuration dependency. The emitted build contains neither the runtime account
nor its trusted setting. The protected Caddy candidate includes the required route
without weakening the existing controls. These are verified candidate properties,
not assertions about a deployed corrective release.

## Capability diagnostic

| Capability | Result | Evidence |
|---|---|---|
| Shell execution on the instance | AVAILABLE | Actual Bash commands executed |
| Repository access | AVAILABLE | `/home/ubuntu/near/sentinel-guard` |
| Git inspection | AVAILABLE | Dirty corrective `main`, ahead by one commit; inventory below |
| Python execution | AVAILABLE | `.venv/bin/python`, Python 3.12.3 |
| Node execution | AVAILABLE | Existing absolute executable, v22.12.0 |
| npm execution | AVAILABLE | Existing npm CLI through Node, 10.9.0 |
| Project verification scripts | AVAILABLE | Executable and subsequently run successfully |
| Service, process, environment, and deployment inspection | AVAILABLE | systemd, `/proc`, Docker, and application GET checks |
| Authenticated public browser inspection | NOT TESTED | No dashboard credentials or authenticated session used |
| Deployment/rollback privileges and execution | NOT TESTED | Activation, reload, restart, and rollback not attempted |

Completion starting state, recorded at 00:53:41 UTC:

```text
repository: /home/ubuntu/near/sentinel-guard
origin fetch/push: https://github.com/DefiAudit0x/sentinel-guard.git
branch: main
HEAD: cab24170ab3e9b6a4b86ea71c4ba38b8e1ec1e8a
upstream: origin/main, 664e8cd8ee76066bc0782e1d45736fdd0cae9f79
ahead/behind: 1/0 against the local remote-tracking reference
staged files: none
deleted files: none
unstaged tracked modifications:
  app/wallet_identity.js
  package.json
  scripts/verify.sh
  tests/local_ui.test.mjs
  tests/local_ui_server.test.js
  tests/wallet_identity.test.js
  ui/main.mjs
untracked files:
  docs/Caddyfile.sentinel-wallet-config.candidate
  docs/DEPLOYMENT_PREPARATION_2026-12-03.md
  docs/sentinel-guard-phase3-20261203.override.conf.example
  tests/caddy_wallet_config.test.mjs
starting git diff --binary HEAD SHA-256:
  132ff308010071ad754707cf192fa8b0ddb0e7aabd6096d9852cab008d214346
starting runbook SHA-256:
  d21baa77ef0f889475297e6d2e0836299a18d02cfd6dfe248a87357649ff268f
```

The exact starting per-file hashes are recorded in
`/tmp/opencode/sentinel-completion-start-20261203.md`. The preceding corrective
report was unavailable in this conversation; on-disk changes matched the requested
correction and the earlier live baseline was available in this runbook. Pre-session
byte identity cannot be independently attested. The override, candidate Caddyfile,
and existing Caddy integration test retained their starting hashes throughout this
completion; this existing runbook is the intentionally updated preparation artifact.

Node and npm are unavailable on the default shell PATH. Use this shell-only
setup for verification; it changes neither the running service nor its environment:

```bash
export PATH="/tmp/opencode/sentinel-guard-validation/node-v22.12.0-linux-x64/bin:$PATH"
npm() {
  command node /tmp/opencode/sentinel-guard-validation/node-v22.12.0-linux-x64/lib/node_modules/npm/bin/npm-cli.js "$@"
}
export -f npm
export SENTINEL_GUARD_TEST_CADDY=/tmp/opencode/sentinel-caddy-2.11.9-isolated
```

The local test wrapper executes `sudo -n /proc/90148/root/usr/bin/caddy "$@"`,
using the already installed Caddy 2.11.9 binary. It was necessary because direct
unprivileged execution of that container-root path returns permission denied.
The integration test adapts the existing candidate and inner proxy, substitutes
temporary loopback ports/upstreams and a local auth stub, disables admin, TLS,
ACME, and config persistence, and terminates its own isolated process afterwards.
It does not modify or reload either production proxy. No certificate/key generation
is needed. Recheck that binary/version and container PID before reusing this setup.

## Production verifier coverage and verification results

The existing `crypto.verify(null, digest, key, signatureBytes)` implementation is
now a named exported function, `verifyEd25519Signature`, used as the service's
default verifier. Its cryptographic behavior is unchanged. Tests import that
production function, rather than a substitute implementation.

The new tests use public keys, messages, and signatures from RFC 8032 section 7.1,
Ed25519 TEST 1, TEST 2, and TEST 3. Only public verification material is stored.
For each vector, the original verifies and an altered message, altered signature,
different valid public key, and truncated signature fail: 15 tests. A sixteenth
test uses the default production authentication service and confirms that the
synthetic witness used elsewhere is rejected before any RPC call.

These tests generate no keys or signatures and use no wallet or provider.
The broader suite uses its existing offline transports and temporary local HTTP
servers. Random challenge/session identifiers are not keys or signatures.

| Command | Exact result |
|---|---|
| Initial `./scripts/verify.sh` before the bundle correction | Exit 0; 168 pytest, 111 unittest, 231 Node tests passed; 0 failed/skipped |
| Initial `npm run test:ui` before the bundle correction | Exit 0; 161 passed; 0 failed/skipped |
| Final `./scripts/verify.sh` | Exit 0; 168 pytest, 111 unittest, 232 Node tests passed; 0 failed/skipped; production build, compileall, and tracked/untracked whitespace checks passed |
| Final `npm run test:ui` | Exit 0; 162 passed; 0 failed/skipped/cancelled/todo |
| `npm run ui:build -- --outDir /tmp/opencode/sentinel-completion-build-final-20261203` | Exit 0; Vite 8.3.8 production build; 478 modules transformed |
| `git diff --check` | Exit 0, no output |
| `git diff --check HEAD` | Exit 0, no output |
| `git diff --no-index --check -- /dev/null FILE` for each of the four untracked files | Exit 1 for file differences; no whitespace/patch diagnostics; exit 1 is not a whitespace failure here |
| `python3 /tmp/opencode/sentinel-completion-audit-20261203.py` | Final exit 0; source/build inventories, actual bundle scan, candidate delta, overlay identity, and complete whitespace checks |
| `python3 /tmp/opencode/sentinel-completion-live-20261203.py` | Exit 0; fresh read-only baseline and GET checks |

Vite 8.3.8 emitted the existing warning for a minified chunk exceeding 500 kB.
No required test was skipped. Both full commands include the actual Caddy test:
one baseline test, one integration parent, and ten integration subtests, all run.
Both also execute the 15 production Ed25519 fixed-vector cases and the production
authentication test that rejects a synthetic witness before RPC. These tests are
not evidence of a live wallet proof/session round trip.

The initial production build at `/tmp/opencode/sentinel-completion-build-20261203`
and its scanner exposed a remaining literal account in the old HTML/controller
recipient defaults. The scan correctly exited 1. The minimal correction removes
those browser defaults; generic preflight now omits the optional recipient, and
the server supplies the same fixed recipient while rejecting explicit substitutions.
Regression assertions cover that behavior. No transaction or policy capability was
activated. Intermediate broad scan assertions also identified unrelated SDK
`expected.accountId` comparisons and adapter-generated Caddy source-file metadata;
both were inspected and classified rather than hidden as a passing exposure check.

The final full verifier's build is `/tmp/sentinel-guard-verify-build.4Icmn8`.
The separate final production build is
`/tmp/opencode/sentinel-completion-build-final-20261203`. All four emitted files
match byte-for-byte across these two builds. Neither was published. Final logs:

- `/tmp/opencode/sentinel-completion-verify-final-20261203.log`
- `/tmp/opencode/sentinel-completion-test-ui-final-20261203.log`
- `/tmp/opencode/sentinel-completion-build-final-20261203.log`
- `/tmp/opencode/sentinel-completion-audit-20261203.json`
- `/tmp/opencode/sentinel-completion-live-20261203.json`

`python3 /tmp/opencode/sentinel-completion-validate-runbook-20261203.py`
exited 0: seven Bash blocks parsed with `bash -n`, two embedded Python blocks
parsed with `ast.parse`, all 17 embedded checksum entries verified, the complete
11-file source and four-file build tables checked against disk, and tracked plus
all untracked whitespace checks clean. No documented activation/rollback code
was executed. This completion changed exactly six repository files:
`app/local_ui_server.js`, `ui/controller.mjs`, `ui/index.html`,
`tests/local_ui.test.mjs`, `tests/local_ui_server.test.js`, and this existing
runbook. All other preexisting corrective files and preparation fixtures retain
their completion-start hashes. Supporting logs/scripts/builds are local under
`/tmp/opencode` (and the verifier's temporary build under `/tmp`).

### Corrective working-tree identity and complete source overlay

Committed HEAD is `cab24170ab3e9b6a4b86ea71c4ba38b8e1ec1e8a` throughout.
Candidate identity is that HEAD plus the eleven-file source overlay below, not
HEAD alone. Ten files are tracked modifications; the Caddy test is untracked.
There are still no staged or deleted files. The three untracked preparation
artifacts are this runbook, the Caddy candidate, and the runtime example.

SHA-256 of final `git diff --binary HEAD`:
`79a916f6bd3daffa76eee5d4c5cee3706218f8a112ae2416f74c897c54ea2f08`.
The complete corrective source identity is SHA-256 of UTF-8 lines
`<file SHA-256><two spaces><repository-relative path><LF>`, sorted by path:
`84abb5237f52dcc1acbe381866f55cb6984b841d5d29860f679d4077a6eba9c8`.
The full 57-file tracked-plus-corrective-source manifest identity, using the same
encoding, is `1ac46b43ba238e595ee037baa6b7d89c10c60db1677e1e8473175f6cbcc06ea2`;
every file/hash is retained in the audit JSON. The untracked preparation documents
are excluded from source identity and fingerprinted separately, avoiding a runbook
self-hash. The unchanged `package-lock.json` hash is
`1472b47830366336a83b6271f6343b2ae2d31f91ff00502c3a0074a5bc304b8b`.

Complete candidate source overlay on the committed HEAD:

| File | SHA-256 |
|---|---|
| `app/local_ui_server.js` | `ac3050d7b41c876590d44a0336a1f2acd987f429c8f9808b0fdf0fe457245521` |
| `app/wallet_identity.js` | `8a50334e4181cde47d7ad9e032f8b93d7c031437009e81b740bbed9b2e634c02` |
| `package.json` | `b4310e626305713e850d9963edbc2dc4bade4bdc43b22ae81110a13658106f30` |
| `scripts/verify.sh` | `7470d6180a15afe75fa5e0a49c439a54ce334b5f8db1d740bcdbdf4546bd6e10` |
| `tests/caddy_wallet_config.test.mjs` | `3e7a1d1a2dc9fdd90316dc3c950bebf802327b67712bacd3458146c68d0c69ae` |
| `tests/local_ui.test.mjs` | `15c3c871fff5dbe469d9e1a64e349664355c1821e9e2c983093c13e5e85f730d` |
| `tests/local_ui_server.test.js` | `6587eb19064d1906726f380a25c641a915b239f5908aa099045a810af7d361f2` |
| `tests/wallet_identity.test.js` | `7a74075faf4c4c768b1868e06d9afbb03c143ed9710b012864cadee6a970191a` |
| `ui/controller.mjs` | `4a41e07c1133f502200b0a27e4977a2c8bb48d039fb5b20367e0b1f9b27f7f7a` |
| `ui/index.html` | `48ecb5872a3ab11b771cbf2f5d13ee4e4f6e394fc3e0f45749e7af92afa61ebc` |
| `ui/main.mjs` | `57f8179af306feded8712c366c57dd33cf3e0311eb08a3306a6e0b9fedbc8921` |

Candidate generated artifacts:

| File | SHA-256 |
|---|---|
| `index.html` | `3c07fc45a987cc7aa3435a420e26befa50f37fed7a3b10442b3d4d5281730a7f` |
| `assets/index-DcQRIr5r.js` | `bd590ab0fa653ce752fd35ae9f3292112ce456ded37140df4e9339fe926b4302` |
| `assets/dist-CN-qy8Dn.js` | `1ce0756af8a8aad5a0b63a9695a99041bf63d34aeb4c72bd7e5d872433ba091e` |
| `assets/index-Aoh2e7Xq.css` | `e3b3e4728c165c3f5fa3d5c31a06ff33e3c59c42aa8527fcc4029663188ec1f1` |

Build identity, using the sorted four-file manifest encoding above:
`287b8db58076f0bdd5841e50c0667f1030caf290676ec36eb252133ab054de52`.

### Actual production-bundle exposure scan

The audit recursively examined every emitted file, including HTML, both JavaScript
chunks, and CSS, both as emitted UTF-8 and after decoding JavaScript `\\uXXXX` and
`\\xXX` escapes. Case-insensitive scans found zero occurrences of
`defiaudit0x.testnet`, `SENTINEL_GUARD_EXPECTED_ACCOUNT_ID`, `expectedAccountId`,
and the removed trusted-client helper names. No public configuration file or source
map was emitted. A broader expected/account variant scan found two distinct SDK
`expected.accountId` transaction-result comparisons (four counts when counting raw
and decoded text); context inspection confirms these are not application trusted
configuration. The historical fixture export in `ui/self_transfer.mjs` is unused
by production code and is eliminated from the actual emitted bundle.

Server integration tests prove the public config response is network-only, two
different private pins produce the same response, malformed/missing pins fail
closed, and query/header/body fields cannot establish the server pin. This does
not conceal an account that a user has independently connected or verified; the
prohibition concerns exposing the server's trusted configuration as client trust.

## Current deployment identity

| Property | Observed value |
|---|---|
| Application service | `sentinel-guard-phase3.service`, active/running |
| Main process | PID `422951`, user `ubuntu`, `node` |
| Started | November 30, 2026, 13:03:39 UTC; zero restarts |
| Working directory and process cwd | `/home/ubuntu/near/sentinel-guard-release-664e8cd` |
| Executable | `/tmp/opencode/sentinel-guard-validation/node-v22.12.0-linux-x64/bin/node` |
| Backend checkout | Detached `664e8cd8ee76066bc0782e1d45736fdd0cae9f79`; tracked files unchanged |
| Frontend | November 30 SDK-normalization overlay, separately fingerprinted below |
| Listener | `127.0.0.1:4175` |
| Unit definition | `/run/systemd/transient/sentinel-guard-phase3.service` |
| Persistence | Transient; not installed for reboot persistence |
| Restart and termination | `Restart=on-failure`, `KillMode=control-group`, 90-second stop timeout |
| Logging | stdout to journal; stderr inherited |
| Drop-ins / environment files | None reported by systemd |
| Stop propagation | `PartOf`, `BindsTo`, `PropagatesStopTo` empty |
| Dependencies | Release `.venv` and `node_modules` symlink to the working repository |

This is a hybrid deployment, not an exact unmodified build of one commit.
The deployed backend does not contain the newly accepted expected-account pin.

| Current deployed file | SHA-256 |
|---|---|
| `app/local_ui_server.js` | `f17541967bbed05222270f0ac9218b6c01af8b812e1390a5e4da1c4d81981c53` |
| `app/wallet_identity.js` | `ccec1125639864e6d5e4d2852794afd4adc95c1bd57404f604fcd021fb3ee91c` |
| `package-lock.json` | `1472b47830366336a83b6271f6343b2ae2d31f91ff00502c3a0074a5bc304b8b` |
| `dist/index.html` | `7e37338e745201bf4d9773770225e1c134762411ef519dcecc40425d6876c363` |
| `dist/assets/index-Dr8rKPum.js` | `11bc66fe7b70ea8238853deb3cea4bf830a66ef600c4157dbc96d5980b277ed5` |
| `dist/assets/dist-B9WikNId.js` | `5420606e6f3b93e8879c841bc72d7a5b6d095c1994616c66279e012b9ed819ae` |
| `dist/assets/index-Aoh2e7Xq.css` | `e3b3e4728c165c3f5fa3d5c31a06ff33e3c59c42aa8527fcc4029663188ec1f1` |
| `dist/assets/index-D_gSl4co.js` (retained older asset) | `c29d8464c62befe50db6809c3e63f90fbe16ef17269aea3d1010886e6c750323` |
| `dist/assets/dist-CO0KWAiR.js` (retained older asset) | `b00142bbbe4e1c21a7b778540426ec217bde611da10f8b33f6c54004a52d03da` |

Full six-file live `dist/` manifest identity:
`debdd406a3054a1e9ef8c00ce15d5966a94a289220b9107d0b944fbbdbb2fcfa`.
All four files in the normalization backup's `new-dist/` exactly match the current
live release. The two additional assets match its `before-dist/`; the November 30
deployment report explicitly records their retention, so these are not new drift.
The current backend checkout has no tracked differences; only its existing `.venv`
and `node_modules` dependency symlinks are untracked. Every live asset above was
fetched over loopback and matched disk, including the SDK and retained old chunks.

The existing rollback release is this entire directory, including its current
`dist/`; do not substitute a fresh build of the old commit. The earlier frontend
backup is `/home/ubuntu/near/sentinel-guard-frontend-backup-664e8cd-sdk-normalization`.
Its `before-dist/` is older than the current frontend and is not the rollback
target for this proposed deployment. Its rollback helper was not run.

## Actual runtime configuration and proxy chain

The transient systemd unit injects environment variables directly with
`Environment=`, not through an environment file, shell launcher, or browser input:

```ini
Environment="SENTINEL_GUARD_UI_PORT=4175" "SENTINEL_GUARD_POLICY_FILE=/home/ubuntu/near/sentinel-guard/examples/ui_demo_policy.json"
```

Both systemd and the running process contain those two Sentinel Guard variable
names. `SENTINEL_GUARD_EXPECTED_ACCOUNT_ID` is absent in both places.
Only relevant non-secret paths/port and presence checks were reported; unrelated
environment values were not printed.

Prepared server-side assignment:

```ini
Environment=SENTINEL_GUARD_EXPECTED_ACCOUNT_ID=defiaudit0x.testnet
```

The exact proposed service override is
`docs/sentinel-guard-phase3-20261203.override.conf.example`. Its future installation
path is `/run/systemd/system/sentinel-guard-phase3.service.d/50-approved-release.conf`.
It selects a separate release directory and injects the account only into the
server process. Existing port, policy, user, and restart properties are inherited.
No `VITE_` variable, HTML injection, browser storage, or client request may establish
the trusted pin. The corrected source resolves the earlier API disclosure issue.
The example override is unchanged, SHA-256
`40576556fc3338967c3b1c6ca88b5200f35cc524a036a068947bd01588487339`.
The future drop-in is absent and was not installed. A fresh allowlisted runtime
configuration fingerprint is
`b5bec78971c1accbd8be3e0ce6f472fa512976db0e7e854e9e63684e017f54d7`,
SHA-256 of canonical sorted compact JSON containing only port, policy path,
`expected_account_present:false`, and `expected_account_matches_required:false`.
This is an allowlisted configuration identity, not a dump/hash of unrelated
environment variables or credentials. Both process and systemd presence checks
confirm the prepared expected-account assignment is still absent in the live unit.

Verified proxy chain:

```text
HTTPS defiaudit.loc.cc (axiom-caddy-1)
  -> authenticated Sentinel matcher
  -> host.docker.internal:4174
  -> sentinel-ui-browser-proxy, host network, 172.17.0.1:4174
  -> 127.0.0.1:4175
```

Public config: `/home/ubuntu/axiom/deploy/Caddyfile`, bind-mounted read-only at
`/etc/caddy/Caddyfile` in `axiom-caddy-1`. Its active admin JSON exactly matched
adaptation of the mounted file. Container PID `90148`, started November 25, 2026,
02:18:18.991257 UTC, restart policy `unless-stopped`.

Inner config: `/tmp/opencode/sentinel-ui-dashboard-proxy/Caddyfile.loopback`,
bind-mounted read-only at `/etc/caddy/Caddyfile` in `sentinel-ui-browser-proxy`.
Container PID `423093`, started November 30, 2026, 13:04:57.613085916 UTC,
restart policy `no`. The config disables its admin endpoint; current mount,
process, listener, and file were inspected, not a live admin JSON comparison.
Both containers run Caddy 2.11.9.

Fresh inspection confirmed the same container PIDs, start times, restart policies,
and zero restart counts. Both use image ID
`sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0`.
Their Caddy binary SHA-256 is
`a563843e11cbce39c557bd429ebb787d56f49d51d9bbb3292cd9b36b37a60cdf`.
The application Node binary SHA-256 is
`177208bfc4a9403121a40c72d038c670f4fd937fa16ca7df0a720e90be0fe2d9`.
Both Caddy mounts remain read-only and match their host-file hashes. The public
active admin JSON still equals adaptation of its mounted file; its canonical
sorted compact JSON SHA-256 is
`0b61340aa0e636e8d8347e3968c8b89e04cb3cb1114609f9b724c492f66f96d5`.
These newly recorded image/binary/JSON identities extend the baseline; prior
artifact tables did not supply independent earlier hashes for those items.

The inner proxy checks Host/Origin and dashboard authentication, rewrites Host
and Origin to loopback, supplies the fixed forwarded host/protocol, forwards only
the two wallet cookie names, and strips Authorization on the app hop. These are
configuration observations, not new traffic-level proof of cookie filtering.

Baseline SHA-256 values:

| Item | SHA-256 |
|---|---|
| Transient service definition | `3419a8c6e3337b72399ccf40bcc28707282bbec8aa2e1a0c4741acd73fabb7fb` |
| Public Caddyfile | `fa31a0e26cfdc71b2d7681e3fffa49da17f6436a4c80bf9e509589b831430346` |
| Inner Caddyfile | `3fd48c84ff915cb325f8c328918172b72341aa47b88102e3100136658e875316` |
| Active policy `examples/ui_demo_policy.json` | `944fc26d9acd74f66753ba1dd01bfbe641661311b4e321509228d2381a2724f3` |
| Inactive proposal `policy-proposals/stage-a-20261129.json` | `71cb77dfcde27dc499fe6b402c73057994aaffcbb829a70a2a0bbce5839c27ed` |

All previously recorded hashes, source revision, service identity, runtime setting
presence/paths, deployed overlay bytes, mounted files, and public matcher contents
match the earlier baseline. No drift or mismatch was found. Policy and inactive
Stage A proposal bytes are unchanged; no policy was activated or modified.

### Exact protected Caddy candidate

`docs/Caddyfile.sentinel-wallet-config.candidate`, unchanged from the completion
starting state, has SHA-256
`56566f599888429c619240914335adec17efcc8705a5c6b6fae949bf82154942`.
Removing its single ` /api/wallet/config` token reproduces the active public
Caddyfile byte-for-byte, including all dashboard and Meteor inspection routes:

```diff
-	@sentinel_ui path /sentinel-guard /sentinel-guard/ /assets/* /api/preflight /api/wallet/challenge /api/wallet/verify /api/wallet/session /api/self-transfer/preflight
+	@sentinel_ui path /sentinel-guard /sentinel-guard/ /assets/* /api/preflight /api/wallet/config /api/wallet/challenge /api/wallet/verify /api/wallet/session /api/self-transfer/preflight
```

The adapted candidate retains all active configuration except that path addition
and Caddy's automatically generated `file_server.hide` source filename: the local
candidate filename becomes `/etc/caddy/Caddyfile` when installed at the mounted
location. The comparison explicitly accounts for that metadata difference. No
dashboard authentication, forwarding, cookie/header filtering, Host/Origin check,
or unrelated route is removed or relaxed. The inner configuration is unchanged;
the actual two-layer isolated integration test exercised its existing controls.

## Health checks actually performed

All live application requests in this preparation were GETs without credentials
or wallet-session cookies. No proof, preflight, challenge, or transaction POST was sent.

| Request | Result |
|---|---|
| Loopback `/` | 200; normalized response HTML exactly matches deployed `dist/index.html` |
| Loopback all five current/retained JS/CSS assets | 200; response SHA-256 exactly matches disk |
| Loopback `/api/wallet/session` without cookie | 401 |
| Loopback `/api/wallet/config` | 404, consistent with old backend |
| Loopback `/` with invalid Host | 403 |
| Loopback `/` with foreign Origin | 403 |
| Public `/sentinel-guard/` without credentials | 401 |
| Public `/api/wallet/config` without credentials | 401 |
| Public `/api/wallet/session` without credentials | 401 |
| Public each current/retained asset without credentials | 401 |

Public 401 results do not establish successful authenticated routing. No dedicated
application readiness endpoint was found in the server routes; root 200 alone
does not prove that the expected account is configured or wallet verification works.

## Exact future deployment procedure

**FUTURE PROCEDURE ONLY — separate owner authorization is required before any
step below. No release or backup directory below was created during preparation.**
Use one Bash session with the shell-only Node/npm and isolated Caddy setup above
and `set -euo pipefail`. Do not set the expected-account variable during a UI build.

1. Recheck repository identity/HEAD/upstream/status, every source and preparation
   hash, all live fingerprints, service/drop-in/environment presence, both proxy
   mounts, and the complete hybrid frontend. Confirm the exact approved candidate
   source-manifest identity and the absence of unexpected changes. Stop on drift.
   Confirm the new paths below do not exist and no service override has appeared.
   Confirm owner authorization covers the public proxy reload and app restart.
2. Create a separate candidate release and freeze recovery bytes. Copy all eleven
   corrective source files, including the untracked Caddy test, plus its candidate
   configuration fixture. Never overlay or rebuild the current hybrid directory:

   ```bash
   set -euo pipefail
   repo=/home/ubuntu/near/sentinel-guard
   hybrid=/home/ubuntu/near/sentinel-guard-release-664e8cd
   release=/home/ubuntu/near/sentinel-guard-release-cab2417-prepared-20261203
   backup=/home/ubuntu/near/sentinel-guard-predeploy-20261203
   dropin=/run/systemd/system/sentinel-guard-phase3.service.d/50-approved-release.conf
   test "$(git -C "$repo" rev-parse HEAD)" = cab24170ab3e9b6a4b86ea71c4ba38b8e1ec1e8a
   test "$(git -C "$repo" diff --binary HEAD | sha256sum | cut -d ' ' -f 1)" = 79a916f6bd3daffa76eee5d4c5cee3706218f8a112ae2416f74c897c54ea2f08
   test ! -e "$release"
   test ! -e "$backup"
   test ! -e "$dropin"
   (
     cd "$repo"
     sha256sum --check <<'CHECKSUMS'
   ac3050d7b41c876590d44a0336a1f2acd987f429c8f9808b0fdf0fe457245521  app/local_ui_server.js
   8a50334e4181cde47d7ad9e032f8b93d7c031437009e81b740bbed9b2e634c02  app/wallet_identity.js
   b4310e626305713e850d9963edbc2dc4bade4bdc43b22ae81110a13658106f30  package.json
   7470d6180a15afe75fa5e0a49c439a54ce334b5f8db1d740bcdbdf4546bd6e10  scripts/verify.sh
   3e7a1d1a2dc9fdd90316dc3c950bebf802327b67712bacd3458146c68d0c69ae  tests/caddy_wallet_config.test.mjs
   15c3c871fff5dbe469d9e1a64e349664355c1821e9e2c983093c13e5e85f730d  tests/local_ui.test.mjs
   6587eb19064d1906726f380a25c641a915b239f5908aa099045a810af7d361f2  tests/local_ui_server.test.js
   7a74075faf4c4c768b1868e06d9afbb03c143ed9710b012864cadee6a970191a  tests/wallet_identity.test.js
   4a41e07c1133f502200b0a27e4977a2c8bb48d039fb5b20367e0b1f9b27f7f7a  ui/controller.mjs
   48ecb5872a3ab11b771cbf2f5d13ee4e4f6e394fc3e0f45749e7af92afa61ebc  ui/index.html
   57f8179af306feded8712c366c57dd33cf3e0311eb08a3306a6e0b9fedbc8921  ui/main.mjs
   56566f599888429c619240914335adec17efcc8705a5c6b6fae949bf82154942  docs/Caddyfile.sentinel-wallet-config.candidate
   40576556fc3338967c3b1c6ca88b5200f35cc524a036a068947bd01588487339  docs/sentinel-guard-phase3-20261203.override.conf.example
   CHECKSUMS
   )
   install -d -m 0700 "$backup"
   install -m 0600 /run/systemd/transient/sentinel-guard-phase3.service "$backup/original-unit.service"
   install -m 0600 /home/ubuntu/axiom/deploy/Caddyfile "$backup/Caddyfile.before"
   cp -a "$hybrid/dist" "$backup/hybrid-dist"
   git -C "$repo" worktree add --detach "$release" cab24170ab3e9b6a4b86ea71c4ba38b8e1ec1e8a
   overlay=(app/local_ui_server.js app/wallet_identity.js package.json scripts/verify.sh tests/caddy_wallet_config.test.mjs tests/local_ui.test.mjs tests/local_ui_server.test.js tests/wallet_identity.test.js ui/controller.mjs ui/index.html ui/main.mjs docs/Caddyfile.sentinel-wallet-config.candidate)
   for file in "${overlay[@]}"; do
     install -m "$(stat -c %a "$repo/$file")" "$repo/$file" "$release/$file"
     cmp -- "$repo/$file" "$release/$file"
   done
   ln -s "$repo/.venv" "$release/.venv"
   ln -s "$repo/node_modules" "$release/node_modules"
   (
     cd "$release"
     ./scripts/verify.sh
     npm run test:ui
     npm run ui:build
     git diff --check
     cd dist
     sha256sum --check <<'CHECKSUMS'
   3c07fc45a987cc7aa3435a420e26befa50f37fed7a3b10442b3d4d5281730a7f  index.html
   bd590ab0fa653ce752fd35ae9f3292112ce456ded37140df4e9339fe926b4302  assets/index-DcQRIr5r.js
   1ce0756af8a8aad5a0b63a9695a99041bf63d34aeb4c72bd7e5d872433ba091e  assets/dist-CN-qy8Dn.js
   e3b3e4728c165c3f5fa3d5c31a06ff33e3c59c42aa8527fcc4029663188ec1f1  assets/index-Aoh2e7Xq.css
   CHECKSUMS
   )
   ```

   Before activation, recompute the full build manifest (including file inventory)
   and exposure scan on this release, and compare the full hybrid backup manifest
   with `debdd406a3054a1e9ef8c00ce15d5966a94a289220b9107d0b944fbbdbb2fcfa`.
   Compare the saved service/Caddy hashes with the baseline. Any mismatch stops
   activation. Shared dependencies follow the current mechanism; this procedure
   authorizes no dependency installation/update, credential operation, or commit.

3. Validate the exact protected Caddy candidate without changing production:

   ```bash
   docker exec -i axiom-caddy-1 caddy adapt --config - --adapter caddyfile --validate < "$repo/docs/Caddyfile.sentinel-wallet-config.candidate" > /dev/null
   ```

   Reconfirm its raw bytes differ from the active file only by the matcher token
   shown above, both mounted configurations still match baseline, and the backup
   is readable and hash-correct. Keep the inner proxy and Meteor launcher intact.

4. Only under separate activation authorization, write the candidate bytes into
   the existing public Caddyfile inode, preserving owner/mode and its single-file
   bind mount. Then validate the mounted bytes and reload the public proxy:

   ```bash
   python3 - <<'PY'
   import hashlib
   import os
   from pathlib import Path
   source = Path('/home/ubuntu/near/sentinel-guard/docs/Caddyfile.sentinel-wallet-config.candidate')
   target = Path('/home/ubuntu/axiom/deploy/Caddyfile')
   data = source.read_bytes()
   assert hashlib.sha256(data).hexdigest() == '56566f599888429c619240914335adec17efcc8705a5c6b6fae949bf82154942'
   assert hashlib.sha256(target.read_bytes()).hexdigest() == 'fa31a0e26cfdc71b2d7681e3fffa49da17f6436a4c80bf9e509589b831430346'
   with target.open('r+b') as stream:
       stream.write(data)
       stream.truncate()
       stream.flush()
       os.fsync(stream.fileno())
   PY
   docker exec axiom-caddy-1 caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
   docker exec axiom-caddy-1 caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile
   ```

5. Install only the fingerprinted server override and restart the application
   service. The override selects the separate release and injects
   `SENTINEL_GUARD_EXPECTED_ACCOUNT_ID=defiaudit0x.testnet` into the server only:

   ```bash
   test ! -e "$dropin"
   sudo install -d -m 0755 /run/systemd/system/sentinel-guard-phase3.service.d
   sudo install -m 0644 "$repo/docs/sentinel-guard-phase3-20261203.override.conf.example" "$dropin"
   sudo systemctl daemon-reload
   sudo systemctl restart sentinel-guard-phase3.service
   systemctl is-active sentinel-guard-phase3.service
   systemctl show sentinel-guard-phase3.service --property=MainPID,WorkingDirectory,DropInPaths,NRestarts
   ```

   This creates a maintenance interruption and clears in-memory wallet sessions
   and challenges. The original transient unit, old release, current hybrid
   frontend, and frozen recovery copy remain intact. Reboot persistence, the Node
   executable under `/tmp`, and shared dependencies remain operational limitations.

6. Post-activation read-only checks: confirm the new PID, executable/cwd, separate
   release revision plus source-overlay identity, intended single drop-in, and
   exact server expected-account presence/equality using allowlisted checks only.
   Confirm the listener remains `127.0.0.1:4175`, root is 200 after removing only
   the response CSP nonce, and all four candidate artifacts match the table.
   Loopback `/api/wallet/config` must be 200 with exactly `{"network":"testnet"}`;
   no expected-account setting/property may be returned or embedded. Cookie-free
   session GET must be 401; invalid Host and foreign Origin must be 403. Recheck
   both policy hashes, inner proxy hash, mounted public candidate hash, and active
   public admin JSON against adaptation of the mounted candidate. Repeat the
   actual bundle scan on the deployed directory.
7. Public unauthenticated entry, all candidate assets, config, and session must
   return 401. An owner, under separately authorized authenticated read-only
   validation, must confirm candidate HTML/assets and network-only config through
   the real dashboard gate, session denial without a wallet session, and the
   protected Host/Origin behavior. Do not request credentials from the owner or
   invoke Connect, Verify, proof, preflight, signing, or transfer controls. Record
   authenticated results only if executed; otherwise leave that release check open.

Explicit rollback triggers after an authorized activation: failed service start
or repeated restarts; wrong executable/cwd/source/build/drop-in; missing/wrong
server pin; config response other than the exact network-only object; any browser
pin exposure; failed asset/HTML fingerprints; authentication, Host, Origin, cookie,
or proxy regression; policy/proposal drift; or failure to complete an owner-required
post-activation gate. Stop use and follow the separately authorized rollback below.

## Exact future rollback procedure

**FUTURE PROCEDURE ONLY — rollback was not executed or tested.** If an authorized
activation occurs and a rollback trigger fires, obtain/use explicit rollback
authorization and return to the recorded hybrid deployment. Do not rebuild the
old commit or use the older frontend rollback helper as a substitute.

1. If the public Caddy matcher was changed, first verify that the backup hash is
   `fa31a0e26cfdc71b2d7681e3fffa49da17f6436a4c80bf9e509589b831430346`.
   Restore its bytes to the existing live file inode, preserving its metadata:

   ```bash
   python3 - <<'PY'
   import hashlib
   import os
   from pathlib import Path
   source = Path('/home/ubuntu/near/sentinel-guard-predeploy-20261203/Caddyfile.before')
   target = Path('/home/ubuntu/axiom/deploy/Caddyfile')
   data = source.read_bytes()
   assert hashlib.sha256(data).hexdigest() == 'fa31a0e26cfdc71b2d7681e3fffa49da17f6436a4c80bf9e509589b831430346'
   with target.open('r+b') as stream:
       stream.write(data)
       stream.truncate()
       stream.flush()
       os.fsync(stream.fileno())
   PY
   docker exec axiom-caddy-1 caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
   docker exec axiom-caddy-1 caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile
   ```

2. Remove only the new override introduced by this deployment, then reload/restart
   the same service so its original transient definition selects the old release:

   ```bash
   printf '%s\n' '40576556fc3338967c3b1c6ca88b5200f35cc524a036a068947bd01588487339  /run/systemd/system/sentinel-guard-phase3.service.d/50-approved-release.conf' | sha256sum --check
   sudo rm -- /run/systemd/system/sentinel-guard-phase3.service.d/50-approved-release.conf
   sudo systemctl daemon-reload
   sudo systemctl restart sentinel-guard-phase3.service
   systemctl is-active sentinel-guard-phase3.service
   systemctl show sentinel-guard-phase3.service --property=MainPID,WorkingDirectory,DropInPaths,NRestarts
   ```

3. Preserve the existing hybrid release and its exact current six-file `dist/`,
   including the normalization overlay and retained prior assets. It was never
   rebuilt or overwritten by the activation procedure. Verify its full manifest
   identity against `debdd406a3054a1e9ef8c00ce15d5966a94a289220b9107d0b944fbbdbb2fcfa`
   and the frozen `$backup/hybrid-dist`; if damaged, restore only the preserved
   exact bytes under owner direction, never a fresh build of commit `664e8cd`.
   Confirm cwd is `/home/ubuntu/near/sentinel-guard-release-664e8cd`, backend and
   static fingerprints match the current-deployment table, loopback root is 200,
   session without cookie is 401, and local `/api/wallet/config` is back to 404.
   Confirm the expected-account variable is absent again. This restores historical
   behavior, including its lack of the new pin; it is not a pinned-security fallback.
   Verify public authentication gates, both proxy hashes and mounted files, active
   public admin JSON, unchanged service definition, and both policy hashes. Only
   the newly introduced drop-in may be removed; do not delete other drop-ins or
   change the existing transient unit. If activation stopped before the drop-in
   was installed, skip its removal and verify the original service selection.
4. Retain the failed candidate and evidence for inspection. Do not reset the main
   checkout, remove worktrees, change policy, or run the older frontend rollback
   helper. No rollback command involves a wallet or blockchain transaction.

## Remaining limits and preserved boundaries

- Meteor's stored connected-account record is re-read immediately before signing;
  there is no independent live wallet account-list query.
- The new tests independently exercise the production Ed25519 primitive. Successful
  full authentication still uses synthetic proofs in integration tests; no real
  Meteor proof/session round trip or live account/key ownership was established.
- Authenticated public routing and browser behavior were not retested. Historical
  reports are supporting provenance, not fresh authenticated-runtime verification.
- The running backend lacks the expected-account pin; the new setting is prepared
  only. The corrected source/build and exact protected matcher delta pass local
  checks, but neither is deployed; separate owner authorization remains required.
- Service and inner proxy lack reboot persistence; Node lives under `/tmp`;
  release dependencies are shared with the working checkout. Rollback is unexercised.
- Owner-managed GitHub authentication/push remains pending. No credential was
  requested, recovered, created, or transmitted.
- Direction D remains the existing owner-controlled `defiaudit0x.testnet` account.
  Stage A destination-key migration remains deferred, its proposal inactive.
- The 0.001 NEAR trial self-transfer remains paused and outside this task. A
  1 yoctoNEAR transfer is prohibited under all circumstances.
- No deployment, live application/configuration modification, service restart,
  proxy reload, live signature request, wallet/provider interaction, key operation,
  policy activation/change, or transfer was performed. The 1 yoctoNEAR transfer
  remains absolutely prohibited. The Meteor inspection launcher was not modified.
