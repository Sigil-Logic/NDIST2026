# F2 in ACL2: the packet and option codec

An executable ACL2 model of PQ-TFTP's packet and option codec, part F2 of the
exercise.  It follows the ICD in [`pq-tftp/icd/`](../../../pq-tftp/icd/):
the requirements PQT-REQ-101 to PQT-REQ-110 of `03-requirements.md`, the
design decisions D-F2-1 to D-F2-4 of `06-design.md`, and the header
`pqt_codec.h`.

The model is checked three ways:

- **Theorems over all inputs.**  Both round trips of PQT-REQ-107, and the
  success criteria of PQT-REQ-101 to PQT-REQ-110 that concern the codec,
  are proved for every datagram and every packet.  These are not tests on
  samples.
- **The trace corpus.**  The model is run on the 13 F2 traces of
  [`pq-tftp/traces/`](../../../pq-tftp/traces/), and each trace is judged
  as the traces' README says.  All 13 pass.
- **Guards.**  The guards of the model's functions and of the trace
  runner's are verified, so they run as Common Lisp without run-time type
  errors.

## Building

You need ACL2 and its community books.  The model was developed with a
development snapshot of both from 2026-12-03.  With `cert.pl` from the books:

```bash
$ACL2_BOOKS/build/cert.pl --acl2 $ACL2 top run-traces
```

Run it from this directory, where `$ACL2` is the ACL2 executable and
`$ACL2_BOOKS` is the community books directory.  A build from scratch
takes about 15 seconds, once the community books it uses are certified.
Certifying `top`
certifies the model and its theorems.  Certifying `run-traces` reads the
trace files and fails unless all 13 traces pass.

The books are written in the package `PQT`, which `package.lsp` defines.
Each book proves its theorems under `std/basic/controlled-configuration`,
which starts from a small theory and turns on FTY's fixing hooks.

## The books

| Book | Contents |
|---|---|
| `types.lisp` | The packet, option, limits and decode-error types: structural only, with field kinds and widths |
| `serialize.lisp` | `serialize-packet`: a packet's octets, laid out as D-F2-1 and D-F2-2 say, with no checks |
| `wellformed.lisp` | `packet-wfp`, `packet-within-limitsp` and `packet-encodablep`: what the decoder can return, and what the encoder accepts |
| `encode.lisp` | `encode`, the model of `pqt_encode`: `serialize-packet` for an encodable packet, a refusal otherwise |
| `decode.lisp` | `decode`, the model of `pqt_decode`: a packet or a typed failure for every datagram, with the checks in D-F2-3's order |
| `roundtrip.lisp` | Both round trips of PQT-REQ-107, and the ERROR finding below |
| `criteria.lisp` | The F2 success criteria as theorems |
| `rfc-divergences.lisp` | Theorems for the departures from the RFCs that the ICD does not state |
| `library-extensions.lisp` | Lemmas about library functions, candidates for the ACL2 libraries |
| `traces.lisp` | The F2 traces, read from their JSON files when the book is certified |
| `run-traces.lisp` | The codec run on each trace, and the verdicts |
| `top.lisp` | The model and its theorems together, under the XDOC topic `f2-codec` |

The types are kept apart from the invariants on purpose.  An ERROR packet
with code 9 is a value of the packet type even though the encoder refuses
it, so the theorems can name the packets the decoder returns but the
encoder refuses.

## Traceability

Each criterion of `03-requirements.md` that concerns the codec, and the
theorem that covers it:

| Criterion | Theorem |
|---|---|
| PQT-SC-101.1 | `decode-oack-opcode`, from `decode-is-unknown-opcode` and `packet-kind-of-decode` |
| PQT-SC-101.2 | `decode-opcode-0`, `decode-opcode-7` |
| PQT-SC-101.3 | `decode-adata-opcode-without-pq` |
| PQT-SC-102.1 | Each malformed shape has its own `decode-error` value |
| PQT-SC-102.3 | `serialize-packet-of-decode`: a datagram that decodes is the serialization of its packet, so no option string is dropped |
| PQT-SC-104.1 | A block number is a `ubyte16` |
| PQT-SC-104.3 | `decode-data-payload-too-long` |
| PQT-SC-105.1 | `encode-refuses-error-above-8` |
| PQT-SC-106.1 | `decode` is total, returning a `decode-result` for every datagram |
| PQT-SC-107.1 | `decode-of-serialize-packet` and `serialize-packet-of-decode`, for every packet, not only the corpus's |
| PQT-SC-108.1 | `decode-data-block-0` |
| PQT-SC-108.2 | `decode-rrq-mode-mail` |
| PQT-SC-109.1 | `decode-blksize-and-blksize-upper-is-duplicate` |
| PQT-SC-109.2 | `decode-of-serialize-packet-with-too-many-options`, and `serialize-packet-of-decode` for "never with the excess ignored" |
| PQT-SC-110.1 | `decode-keminit-bad-length`, for every wrong length, not only one octet off |
| PQT-SC-110.2 | `len-of-decoded-adata-payload`, `decode-adata-payload-too-long` |

PQT-SC-102.2 and PQT-SC-106.2 are about memory reads and spans, which only
the C code has.  The other criteria of these requirements are about F1.

The function and theorem documentation cites the requirement or design
decision each definition follows.

## Finding: PQT-REQ-107's second round trip fails for ERROR codes above 8

PQT-REQ-107 says that encoding the decoding of a datagram that decodes
gives the same datagram back.  Two other parts of the ICD contradict it:

- D-F2-3 has the decoder accept an ERROR with any 16-bit code.
- D-F2-4 and PQT-SC-105.1 have the encoder refuse an ERROR with a code of 9
  or above.

So the datagram `00 05 00 09 00`, an ERROR with code 9 and an empty
message, decodes, and the encoder refuses what it decodes to.
`pqt-req-107-fails-for-error-9` proves this.  `encode-of-decode` proves the
second round trip for every other datagram that decodes, and needs that
exception as a hypothesis.

D-F2-4 also describes the encodable packets as those whose encoding decodes
back under the most permissive limits.  That description admits ERROR 9,
so D-F2-4 also disagrees with its own list of refusals.  Either the decoder
should refuse codes above 8, or PQT-REQ-107 should exempt them.  This model
follows the ICD as written.

## Departures from the RFCs

[`rfc-divergences.md`](rfc-divergences.md) compares the codec with the RFCs
the ICD cites, and says which departures the ICD records.  Two are not
stated against the RFC: the bound of 16 option pairs per request, and the
refusal of an ACK or ERROR with extra octets.  `rfc-divergences.lisp`
proves both.
