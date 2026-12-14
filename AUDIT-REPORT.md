# Audit: Juice safes v2 — paid sends, STX/USDCx fee caps, -now-with-fee (new code only)

- **Bounty:** `mx5mggpy8d684633930c` — 4,000 sats, closes 2026-12-16T00:00Z
- **Contracts:** `SPV9K21TBFAK4KNRJXF5DFP8N7W46G4V9RCJDC22.juice-savings-v2`,
  `.juice-trading-v2`, `.juice-safe-auth-helpers-v4` (sources read on chain;
  v1 `.juice-savings` / `.juice-trading` used for the diff)
- **Method:** full v1→v2 diff review of both safes (the new functions are
  byte-identical in savings-v2 and trading-v2 — verified by extraction),
  helpers-v4 hash review, fee-cap arithmetic bounds, on-chain read-only checks
  of the sBTC/USDCx principals and decimals, and a dedup pass over the first
  all 34 board submissions (via the submissions endpoint). The two Low
  observations below were already reported by earlier submissions
  (token-lock asymmetry: mxfjfq5scd0b6b30129f, 9 Dec; propose-overwrite
  cap-lowering lockout: mxix3mhk124656c4113b, 11 Dec; default-ceiling:
  mxfjfq5scd0b6b30129f / mxiyvapm9763dc8359d2). They are independently
  confirmed here with exact traces and are NOT claimed as first findings.
  The value of this entry is the full re-audit coverage, the bounds, and
  the corrections to competitor claims noted at the end.

Line numbers are juice-savings-v2 unless stated; trading-v2 is identical code
at +13 lines for the transfer functions.

## Findings (independently confirmed; first reported by earlier submissions — not claimed)

### F1 (Low, observation): `confirm-max-stx-gas-amount` / `confirm-max-usdcx-gas-amount` ignore the token lock — a cap raise can be confirmed during the passkey freeze

Every other passkey-signed function added in v2 asserts the token lock:

- `stx-transfer-with-fee` sig-auth branch — L985
  `(asserts! (not (var-get token-lock-enabled)) err-token-locked)`
- `sip010-transfer-with-fee` sig-auth branch — L1067
- `execute-pending-stx-transfer-now-with-fee` — L1475 (both branches)

The two new cap-confirm functions do not:

- `confirm-max-stx-gas-amount` — L345–398: signature check, optional sBTC gas,
  pending-exists assert, cooldown assert, then
  `(var-set max-stx-gas-amount (get amount pending))`. No `err-token-locked`
  assert anywhere in the body.
- `confirm-max-usdcx-gas-amount` — L421–474: identical shape, no lock assert.

The token lock is the freeze for a suspected passkey compromise:
`toggle-token-lock` (L478) can be enabled by the admin alone
(`(try! (is-admin-calling tx-sender))` on the enable path via sig-auth none,
and disable is admin-only), and while enabled every passkey-signed transfer
reverts `u4019`. But cap governance stays live for the compromised key.

Exact trace:

1. Owner has lowered `max-stx-gas-amount` to `u10000` (0.01 STX/tx,
   0.25 STX/period budget).
2. A raise to the ceiling `u1000000` is pending
   (`propose-max-stx-gas-amount`, admin, L329), or is proposed before the
   incident is noticed.
3. Passkey compromise is suspected; admin enables the token lock.
   Passkey-signed `stx-transfer-with-fee` / `sip010-transfer-with-fee` /
   `-now-with-fee` now revert `u4019`.
4. After the cooldown, the compromised passkey calls
   `confirm-max-stx-gas-amount` with a valid signature over
   `{auth-id, amount: u1000000}`. No lock assert fires; the cap becomes
   `u1000000`. Same for USDCx via `confirm-max-usdcx-gas-amount`.
5. The fee channel bound jumps 100× under the freeze: 1 STX/tx and
   25 STX/period (and 1 USDCx/tx, 25 USDCx/period), instead of the
   owner-chosen 0.01/0.25. Any subsequent fee extraction that is bounded
   only by these caps — including the known admin-branch fee path, which
   the bounty lists as out of scope on its own — inherits the raised bound,
   and the raised cap persists after the lock is lifted.

Severity is Low and the design intent is arguable: it needs a pending
proposal plus the compromised passkey, direct extraction still needs a fee
path, the v1 `confirm-max-gas-amount` and other governance functions
(`set-wallet-config`, `confirm-transfer-wallet`, `propose-recovery`) also
ignore the lock, and cap *lowering* during a freeze should stay possible.
It is recorded here as a confirmed asymmetry (first reported by
mxfjfq5scd0b6b30129f), not as a novel claim. If the lock is meant to freeze
passkey governance as well as passkey transfers, the fix is one assert in
each confirm function, optionally only when the pending amount raises the
cap.

Fix: add `(asserts! (not (var-get token-lock-enabled)) err-token-locked)`
to `confirm-max-stx-gas-amount` and `confirm-max-usdcx-gas-amount`
(and, for consistency, `confirm-max-gas-amount`). Cap *lowering* during a
freeze is safe to allow if desired: assert the lock only when
`(> (get amount pending) (var-get max-stx-gas-amount))`.

### F2 (Low): `propose-max-*-gas-amount` overwrites the pending proposal and resets the cooldown — cap reduction can be blocked indefinitely by the proposing key

`propose-max-stx-gas-amount` (L329–344) and
`propose-max-usdcx-gas-amount` (L405–420) unconditionally overwrite:

```clarity
(var-set pending-max-stx-gas {
  amount: amount,
  proposed-at: burn-block-height,
})
```

There is no check for an existing unconfirmed proposal. Confirm requires
`burn-block-height >= proposed-at + effective-cooldown` (L383–385), where
effective cooldown is the wallet cooldown (144–4032 burn blocks).

Exact trace (cooldown 144):

1. At burn height H, admin proposes lowering the STX cap to `u10000`.
   The passkey signs the confirm hash over `{auth-id, amount: u10000}`.
2. At H+143, admin re-proposes the same `u10000`. `proposed-at` resets to
   H+143. The passkey's confirm now reverts `err-in-cooldown (u4009)`
   until H+287, even though the signed amount never changed.
3. Repeating step 2 every 143 blocks blocks the reduction forever. A
   re-proposal with a *different* amount additionally invalidates the
   already-signed confirm hash (the hash binds `amount`).

Cap lowering is the safety direction of cap governance; under the current
code the proposing key (admin) can unilaterally veto it forever, and the
passkey side has no way to force a reduction through. The same overwrite
shape exists in v1 `propose-max-gas-amount`; v2 adds two more instances
(STX and USDCx caps).

Fix: reject a new proposal while one is pending and unexpired, or keep the
earliest `proposed-at` when re-proposing the same amount, or bind the
confirm hash to `proposed-at` so a reset is visible to the signer.

Related observation: the confirm cooldown is evaluated from the wallet
config at confirm time, not snapshotted at propose time (pending stores
only amount + proposed-at). Shortening the cooldown via config change
after a proposal therefore shrinks that proposal's veto window. This is
adjacent to the cooldown-anchored period finding already reported
(mx65fb1157781720aa21) and mirrors v1; not claimed separately.

### Design note (Info): fee caps default to the ceiling and cannot be set at onboard

`max-stx-gas-amount` and `max-usdcx-gas-amount` initialise to `u1000000`
(the ceiling, L81–82), and `onboard` (L2029) takes thresholds and cooldown
but no fee-cap parameters. Every new v2 safe therefore starts with the
maximum fee channel — 1 STX/tx, 25 STX/period and 1 USDCx/tx,
25 USDCx/period (period = wallet cooldown, 144–4032 burn blocks) — even if
the owner chose minimal spending thresholds, until a propose/confirm cycle
(≥1 cooldown) lowers them. Consider onboard parameters or a lower default.

## Checked clean (with bounds)

- **Hash domain separation (helpers-v4).** Domain hash binds
  `wallet = contract-caller` (the safe) and `chain-id`; topics are distinct
  (`stx-transfer-paid`, `sip010-transfer-paid`, `execute-now-paid`,
  `confirm-max-stx-gas-amount`, `confirm-max-usdcx-gas-amount`) and do not
  collide with the v1/v7/v10/mm-v1 topics. Cross-safe, cross-chain and
  cross-topic replay do not verify. The paid hashes bind `fee` and
  `fee-to`; a front-runner who is neither the signed `fee-to` as
  tx-sender nor as sponsor produces a different hash and the signature
  fails, so the fee cannot be redirected on the passkey path.
- **Replay.** `consume-signature` (L1654) keys replay on the full
  message-hash and on `sha256(authenticator-data || signature)`;
  pending-op ids come from a monotonic `operation-nonce`, so
  `execute-now-paid` signatures cannot be replayed onto a later op.
- **Cap arithmetic.** Per-tx `fee <= cap`; per-period
  `bucket + fee <= cap * 25` checked before the bucket write on all three
  fee paths (STX, USDCx, sBTC). Max bucket value is 25,000,000 — no uint
  overflow. `gas-stx` / `gas-usdcx` / `gas` buckets are independent;
  rollover in `get-current-spent` (L99) zeroes all buckets atomically on
  the first write after `period-start + cooldown`.
- **Atomicity.** Fee leg, bucket write, queue/execute and amount leg are in
  one transaction; any failure (insufficient balance for amount after fee,
  cap exceeded, memo mismatch) reverts the fee, the bucket write and the
  signature consumption together. A queued op whose execution later fails
  for balance stays pending and retryable; the creation fee is the only
  sunk cost (already reported by others for the veto case).
- **2FA on `-now-with-fee`.** `authorize-now-paid` (L1403) mirrors the
  plain `-now`: passkey-created ops confirm by admin, admin-created ops
  confirm by passkey signature over `{auth-id, op-id, fee, fee-to}`.
  The unsigned admin-branch fee itself is already reported by earlier
  submissions and is not claimed here.
- **Token principals.** `USDCX-CONTRACT`
  (`SP120SBRBQJ00MCWS7TM5R8WJNTTKD5K0HFRC2CNE.usdcx`, 6 decimals) and
  `SBTC-CONTRACT`
  (`SM3VDXK3WZZSA84XXFKAFAF15NNZX32CTSG82JFQ4.sbtc-token`, 8 decimals)
  verified on chain via read-only `get-name` / `get-decimals`; the
  `u1000000` ceilings are 1 STX and 1 USDCx respectively.
  `sip010-transfer-with-fee` rejects any other token with `u4030` before
  auth, including at fee 0.
- **Onboard / register-wallet (scope item 5).** `onboard` is
  deployer-only and one-shot (`pubkey-initialized`); it registers against
  the v2 template name in `fakfun-wallet-core-v2`, whose `register-wallet`
  requires `contract-hash?` of the caller to match the verified hash for
  that template and whitelists the caller instance, not the argument.
  Pre-onboard admin is the zero address, so no cap proposal can be planted
  before onboard.
- **Fee-first ordering.** In both `-with-fee` transfers the fee is checked
  against caps and paid before the threshold/queue branch; a queued
  over-limit transfer paying its fee is listed out of scope, and the
  veto-loss variant is already reported by earlier submissions.

## Reproduction

Call sequences (savings-v2; trading-v2 identical):

F1:
1. `propose-max-stx-gas-amount u1000000` (admin)
2. `toggle-token-lock true none none` (admin)
3. wait `cooldown-period` burn blocks
4. `confirm-max-stx-gas-amount {auth-id, pubkey, signature over
   build-confirm-max-stx-gas-amount-hash {auth-id, amount: u1000000}, ...}
   none` (passkey) → `(ok true)`, `get-max-stx-gas-amount` returns
   `u1000000` while `get-token-lock-enabled` returns `true`.
   Control: `stx-transfer-with-fee` with a passkey sig-auth in the same
   state reverts `(err u4019)`.

F2:
1. `propose-max-stx-gas-amount u10000` (admin) at burn height H
2. at H + cooldown − 1: `propose-max-stx-gas-amount u10000` (admin) again
3. `confirm-max-stx-gas-amount <valid passkey sig over amount u10000> none`
   → `(err u4009)`; repeat step 2 to block indefinitely.

## Dedup and corrections to earlier submissions

Already reported by earlier submissions and not re-claimed here:
admin-branch unsigned/self-directed fee and sponsor capture
(mx5n01xi4fe426e92258, mx5sdg9d27770c9d4860, mx7kp1ul09cf80372c5b,
mx7qy4i95687866f815b, mx95xr0jc514e98c54c2, mxerqhwu3f34477d710e,
mxfeedt4eb2e54026c72, mxi7y7po0a517f1bebff, mxjpjor1466594d8d4d5,
mxlvl2uuf83380b18ed5); sig-auth=none threshold/cooldown/2FA bypass
(mx5q6oyhb6a237b6eae6, mx6ytgcn720cfa8e40c5); confirm-hash stale-signature
replay (mx5n2d5f18377f4a56af); arbitrary gas trait in confirm-max-*
(mx6484ud0848d1051196); cooldown-anchored period reset
(mx65fb1157781720aa21); fee lost on veto / create+veto drain and
fixed-window boundary (mx6oxj0g281e3394b75b, mxcspv7u8fac923b7ab5);
double fee create+execute (mx6y23745d4f83d0fc4c); replayable reverted /
non-expiring authorizations and auth-id reuse (mx7d51o81c0700e8be73,
mxcsho4cd70e1757a483, mxj7jafh97ad155c43de); token-lock asymmetry
(mxfjfq5scd0b6b30129f); propose-overwrite cap-lowering lockout
(mxix3mhk124656c4113b); default-ceiling caps (mxfjfq5scd0b6b30129f,
mxiyvapm9763dc8359d2); creator key not stored for the 2FA rule
(mxj6mthee75f2b29d332, mxkqbmquae760d398ece); token-name not bound in the
signed SIP-010 paid hash (mxkd84qxbd0db52afc38); sBTC fee sharing the
gas-station bucket (mxi2wevia78ceba23db5, mxlc8dsucb74be71416e).

Correction: the cross-safe replay claim for `build-execute-now-paid-hash`
(mx5q6oyhb6a237b6eae6, F2) does not hold. `get-domain-hash` in
helpers-v4 binds `wallet: contract-caller`, and `authorize-now-paid`
calls the builder from inside the safe, so the domain hash differs per
safe; a signature for savings-v2 does not verify on trading-v2 (and
`chain-id` blocks cross-chain replay). The same binding protects the
other three paid hash builders.
