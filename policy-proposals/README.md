# Inactive policy proposals

Files in this directory are review artifacts. The application does not load
this directory, and no proposal here is an active spending policy.

## Stage A Testnet proposal

[`stage-a-20261129.json`](stage-a-20261129.json) allows only
`sg-stage-a-20261129-aa8dd2db.testnet` and sets a maximum of
`1000000000000000000000` yoctoNEAR. It does not authorize an action by itself.
The self-transfer route independently requires Testnet, the authenticated
wallet account as both signer and receiver, exactly one native NEAR `Transfer`,
and exactly `1000000000000000000000` yoctoNEAR. Existing risk, recipient,
balance, and review checks remain in force.

## Future activation mechanism

Activation is intentionally manual and separate from this proposal: after the
owner/operator separately authorizes the change, copy this JSON to a
permission-restricted absolute path outside the UI static directory, then set
`SENTINEL_GUARD_POLICY_FILE` to that exact path in the future service
configuration. The server's existing startup validation rejects a missing,
relative, or UI-served policy path. No file in this directory is selected by
default, and this proposal has not been activated.
