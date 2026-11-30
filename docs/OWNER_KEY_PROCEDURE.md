# Future owner-controlled Meteor key procedure

This document records technical prerequisites only. It does not authorize a
key operation, wallet prompt, signature, or transaction.

1. The owner uses Meteor on the intended Testnet account and generates a new
   key inside Meteor. The private key remains inside the owner's wallet.
2. The owner provides only the new public key (`ed25519:<base58>`). No private
   key, seed phrase, wallet export, or signing material is requested or copied
   by Sentinel Guard.
3. A separately reviewed and explicitly owner-authorized AddKey operation is
   performed later by the wallet. It is not prepared or submitted by this
   remediation. Its account, public key, permission, and finalized outcome must
   be checked independently before proceeding.
4. Confirm independently through finalized Testnet RPC that the new public key
    exists on the intended account with `FullAccess`, which the current
    authentication design requires. A function-call key cannot establish this
    wallet session.
5. The owner then tests a genuine NEP-413 proof through Meteor. The wallet
   signs the server-issued message for the exact application audience and
   recipient; Sentinel Guard verifies the signature against the independently
   observed public key and account.
6. Removing the older server-held key is a separate owner decision and a
   separate, explicitly reviewed operation. It is not implied by adding or
   testing a new key.

No AddKey or DeleteKey transaction is generated or submitted by this project
change.
