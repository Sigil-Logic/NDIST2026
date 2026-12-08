# F3 and F4 in Tamarin: the post-quantum handshake, the transfer keys, and tagged blocks

**Status**: Draft for review
**Date**: 2026-12-08
**Parts**: F3 (handshake, key schedule, transfer keys) and F4 (per-block tags)
**Tool**: Tamarin 1.12.0 with Maude 3.5.1
**Source**: [`pq-tftp/icd/06-design.md`](../../../pq-tftp/icd/06-design.md) D-F3-1 to D-F3-3 and D-F4-1 to D-F4-3; requirements PQT-REQ-301 to 312 and 401 to 407; [`ASSUMPTIONS.md`](../../../pq-tftp/ASSUMPTIONS.md) A-01, A-02, A-04, A-10

---

A symbolic model of PQ-TFTP's authentication layer, against the Dolev-Yao adversary of A-01 and A-10: an adversary who reads, drops, alters, and injects every datagram, may reveal the server's secret key, and may itself act as a device.

It is the protocol-level half of verifying the PQ layer.  The Rust implementation of F3 and F4 is to follow, in Verus, beside the F1/F2 work in [`work/f1/neemask-verus/`](../../f1/neemask-verus/), with each spec function a transcription of a rule here.

## Running it

```bash
tamarin-prover --prove pqtftp.spthy     # 13 lemmas, about 2 s
python3 mutations.py                    # 7 broken designs, about 10 s
```

## Results

| Lemma | Kind | Requirement | Result |
|---|---|---|---|
| `executable` | an honest handshake, transfer, block, and ACK are possible | (calibration) | verified |
| `session_key_secrecy` | the session key is secret unless the server's key is revealed | PQT-REQ-303 | verified |
| `server_authentication` | a device that reaches ESTABLISHED talked to the holder of the server's key, which derived the same session id and key | PQT-REQ-304 | verified |
| `session_id_unique` | no two handshakes establish the same session id; a recorded KEMREPLY fails a new handshake | PQT-REQ-303, 305; PQT-TS-03 | verified |
| `transfer_key_secrecy` | the data and ACK keys are secret | PQT-REQ-308 | verified |
| `block_integrity_and_binding` | every block the device accepts was sent by the server in a transfer with the device's own request, agreed values, session, and transfer nonce | PQT-REQ-401, 403, 308; PQT-SC-308.1, 308.2; PQT-TS-01 | verified |
| `request_agreement` | that transfer began from the device's own request | PQT-REQ-308 | verified |
| `ack_integrity` | in a transfer an honest device requested, every AACK the server accepts came from that device in that transfer | PQT-REQ-402 | verified |
| `no_downgrade_with_pq_required` | a device with PQRequired never accepts an unauthenticated block | PQT-REQ-309 | verified |
| `downgrade_without_pq_required` | without PQRequired, an on-path adversary strips the PQ options and feeds the device a block the server never sent | PQT-TS-02 | attack found, as the ICD says |
| `device_not_authenticated` | the adversary completes a handshake and a transfer with the server, and no device takes part | PQT-REQ-312, PQT-RR-06 | attack found, as the ICD says |
| `replay_to_server` | one recorded device request, replayed, starts a second server transfer under the same keys | PQT-RR-15 | attack found, as the ICD says |
| `no_forward_secrecy` | a session key falls to whoever later obtains the server's key and recorded the KEMINIT | (not claimed either way) | attack found |

The four "attack found" lemmas are calibration.  The ICD records each as a residual risk, so a faithful model must exhibit it; a model too weak to find the attacks the designers know of is not one to trust on the ones they don't.

All "verified" lemmas assume the server's secret key is not revealed (before the event, for the authentication and integrity lemmas; ever, for secrecy), as A-04 states.

## Calibration by mutation

`mutations.py` breaks the design and checks that the lemmas that should fail do.  Every one behaves as expected:

| Mutation | Breaks | Lemmas that fail |
|---|---|---|
| `no_confirm_check` | the device skips key confirmation | `server_authentication` |
| `no_nonce_in_keys` | the transfer nonce is not in the transfer keys | `block_integrity_and_binding`, `request_agreement`, `ack_integrity`: blocks replay across transfers |
| `oack_unbound` | the agreed values (the OACK) are not in the transfer keys | `block_integrity_and_binding`, `request_agreement`: an altered OACK goes unnoticed |
| `request_unbound` | the filename and options are not in the transfer keys | the same two: an altered RRQ goes unnoticed |
| `no_nonce_in_transcript` | the device nonce N is not in the transcript | none (see Findings) |
| `entropy_reused_with_N` | the KEM entropy repeats; N kept | none |
| `entropy_reused_without_N` | the KEM entropy repeats; N dropped | `session_id_unique` |

## Findings

1. **The device nonce N is defense in depth, and the model can say for what.**  With fresh KEM entropy (A-02), leaving N out of the transcript changes no result: the ciphertext is already fresh, so it already makes every transcript unique.  With the entropy repeated, N is what keeps session ids unique; without it, a recorded KEMREPLY establishes a second handshake.  PQT-REQ-303's note credits N with making a recorded KEMREPLY fail; more precisely, N does that when A-02 fails, and the fresh ciphertext does it when A-02 holds.  Block integrity survives repeated entropy either way, because the transfer nonce is fresh.
2. **No forward secrecy against the server's key.**  Whoever obtains the server's secret key and has recorded a KEMINIT derives that session's keys.  It harms neither integrity (the transfer has ended) nor a stated claim (01-conops.md disclaims confidentiality), but neither 01-conops.md nor A-04 says it, and the red team may want it said.
3. **Every residual risk the ICD records in this layer is reproduced**: downgrade without PQRequired (PQT-TS-02), one-way authentication (PQT-REQ-312), and replay of a request to the server (PQT-RR-15).
4. **One lemma was wrong at first, and Tamarin said so.**  `ack_integrity` was first stated as "... or the adversary knows `Kack`", written `K(Kack)`.  Tamarin falsified it with a trace that forges the tag from a revealed server key.  In a Tamarin lemma, `K(x)` marks the adversary *sending* `x` (rule ISend), not knowing it, so as an escape clause in a conclusion it never fires.  The statement above replaces it, and the comment in the model records the history.

## What is abstracted

- **The KEM is public-key encryption of a fresh shared secret**: `ct = aenc(ss, pkS)`, decapsulation `adec(ct, skS)`.  A ciphertext not made for `pkS` decapsulates to the irreducible `adec(ct, skS)`, a value only the key holder can compute: ML-KEM's implicit rejection.  This KEM is as binding as encryption.  ML-KEM's weaker binding properties are not modelled; the transcript's inclusion of `H(pkS)` and `ct` is what should make them irrelevant, and a model with a weaker KEM would test that.
- **`sid = th[0..8)` is a free function**, so 64-bit session ids never collide here.
- **KDF, MAC, and the hash are ideal** (A-01): free functions, and a tag verifies only by recomputation.
- **A request is a filename and an option term, and the agreed values one term.**  D-F3-3's lower-casing and sorting, which make some octet changes harmless, are not modelled, so every change here is a change of meaning.
- **Not modelled**: TIDs, timers, retransmission, the failure count of D-F4-2, the session table's size, lifetime, and eviction (D-F3-4), ERROR packets, and wiping (PQT-REQ-311).  None is a secrecy or authentication property; the table and the failure count are availability (PQT-TS-05, PQT-RR-03), and wiping and constant-time comparison (PQT-REQ-406) are implementation obligations no protocol model can express.
- **One mutation was inconclusive**: one key for both DATA and ACK did not terminate within 10 minutes.  In the model a block number is any term, so a reflected ADATA tag over `<n, p>` can pose as an AACK tag over the block "number" `<n, p>`.  The 16-bit block field makes that impossible on the wire, so this mutation needs typed block numbers to mean anything, and is left out of `mutations.py`.

## Installing Tamarin and Maude

Both publish macOS arm64 builds on GitHub, which avoids trusting a Homebrew tap:

```bash
curl -LO https://github.com/tamarin-prover/tamarin-prover/releases/download/1.12.0/tamarin-prover-1.12.0.arm64_tahoe.bottle.tar.gz
curl -LO https://github.com/maude-lang/Maude/releases/download/Maude3.5.1/Maude-3.5.1-macos-arm64.zip
tar xzf tamarin-prover-1.12.0.arm64_tahoe.bottle.tar.gz && mv tamarin-prover/1.12.0 ~/.local/tamarin
unzip Maude-3.5.1-macos-arm64.zip -d ~/.local/maude
export PATH=$HOME/.local/tamarin/bin:$HOME/.local/maude:$PATH
```

Both are also on the NDIST server (`smoke/tests/tamarin`).

## License

Derived from the PQ-TFTP Digital ICD, and offered under the same license, [CC BY-NC-SA 4.0](../../../pq-tftp/LICENSE).

<!--
Local Variables:
auto-fill-function: nil
End:
-->
