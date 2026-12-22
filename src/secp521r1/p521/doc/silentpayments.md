# `secp521r1` Silent Payments Module

`p521/include/secp521r1_silentpayments.h` implements BIP 352-style Silent Payments
over NIST P-521 (`secp521r1`) using full `(x, y)` `packed66` public keys and
Roasbeef `libp521/v4` length-framed SHAKE256 domain separation.

## Domain-Separated Hashes

All Silent Payments scalar hashes use `libp521/v4` SHAKE256 `D(66, tag, ...)`
with top 7 bits masked (`h[0] &= 0x01`) and strict rejection if `0` or `>= n`
(rejection probability $(2^{521} - n) / 2^{521} < 2^{-260}$):

- **Input hash (`"sp/inputs"`):** `[outpoint_smallest36, packed66(A_sum)]`
- **Output tweak (`"sp/sharedsecret"`):** `[packed66(ecdh_shared_point), be32(k)]`
- **Label tweak (`"sp/label"`):** `[scan_key66, be32(m)]`

## P-521 Security Notes

- Full `(x, y)` keys eliminate taproot even-`y` negation ambiguity: every transaction
  output produces a single label candidate (`tx_output - unlabeled_output`), batched
  8 at a time with Montgomery's trick (`p521_ge_set_all_gej_var`).
- Because `(0, ±sqrt(b))` IS a valid point on NIST P-521 (whereas `y == 0` is never
  on curve), `prevouts_summary` and `label` validation check both coordinate range
  `< p`, `!fe_is_zero(&y)`, and `ge_is_valid_var` on untrusted bytes.
- `secp521r1_silentpayments_recipient_scan_outputs` validates `prevouts_summary` as
  untrusted data (returning `0` on corruption rather than aborting) and scrubs all
  secret intermediates (`scan_key_scalar`, `shared_secret`, per-iteration tweaks and
  label buffers) via `secp256k1_memclear_explicit`.
- **Constant-time scope:** Computing the ECDH shared secret
  (`p521_sp_create_shared_secret`) runs in constant time via
  `p521_ecmult_const_blinded` and constant-time `p521_ge_set_gej`. In addition,
  both sender (`p521_sp_create_output_pubkey`) and scanner
  (`secp521r1_silentpayments_recipient_scan_outputs`) compute `B_spend + t_k*G`
  in constant time via `p521_sp_pubkey_tweak_add_ct` (`p521_ecmult_gen`, or
  `p521_ecmult_const_blinded` on `secp521r1_context_static`, followed by
  complete `p521_gej_add_ge`, constant-time `p521_ge_set_gej`, and canonical
  `p521_fe_normalize` mod `p = 2^521 - 1` before declassifying the public
  output point `P_k`). Only the 1-bit `valid` / `is_inf` flags and the canonical
  public output point are declassified; matching outputs are still branched on
  by the scanner as required by the API.
