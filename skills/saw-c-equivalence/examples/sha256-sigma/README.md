# Worked example: the SHA-256 logical functions in C, proved equal to Cryptol with SAW

| File | Role |
|---|---|
| `sha256_sigma.c`, `.h` | The code: `Ch`, `Maj`, Σ0, Σ1, σ0, σ1 (FIPS 180-4 §4.1.2) and the round temporaries `T1`, `T2` (§6.2.2 step 3), on 32-bit words |
| `SHA256Sigma.cry` | The Cryptol specification, written from FIPS 180-4, and its validation properties |
| `sha256_sigma.saw` | SAW: each C function equals the specification for all 32-bit inputs; `T1`, `T2` by composition |
| `fips_test.c` | Runs the real C as a full SHA-256 compression of "abc" and checks the FIPS 180-4 example |
| `run.sh` | Everything, from a clean checkout, under a time bound per stage (`BOUND`, default 600 s) |
| `mutants.sh` | The mutant list: a control run, then each mutant and its expected outcome |

Run: `./run.sh`, then `./mutants.sh`.  Both exit 0 on success.  Tested with SAW 1.6, Cryptol 3.6.0, and Apple
clang 21 on macOS; `run.sh` uses `clang-19` where it exists, as on the NDIST server.

## Traceability

| Identifier | Claim | Source |
|---|---|---|
| SL-SAW-V001 to V006 | `sha256_ch`, `_maj`, `_bsig0`, `_bsig1`, `_ssig0`, `_ssig1` equal `Ch`, `Maj`, `BSIG0`, `BSIG1`, `SSIG0`, `SSIG1` for all inputs, at `-O0` and `-O1` | FIPS 180-4 §4.1.2, eqs. (4.2) to (4.7) |
| SL-SAW-V007, V008 | `sha256_t1`, `sha256_t2` equal `T1`, `T2`, using V001 to V004 as overrides | FIPS 180-4 §6.2.2 step 3 |
| SL-SAW-P001 | A compression built from the specification gives the FIPS example digest of "abc" (`ba7816bf…15ad`), exercising every function | FIPS 180-4 example; K and H(0) from §4.2.2 and §5.3.3, computed from the roots of the primes |
| SL-SAW-P002 | `T1` and `T2` agree with the example's state after round 0 | FIPS 180-4 example |
| SL-SAW-P003 to P012 | `Ch` is bitwise select; `Maj` is bitwise majority, symmetric, idempotent; Σ0, Σ1 equal the shift-and-or form of ROTR; all four sigmas are GF(2)-linear; their images of bit 0 and bit 31 fix the rotation and shift amounts | FIPS 180-4 §3.2, §4.1.2 |
| Assumptions | None: no `llvm_precond`, and every override is proved earlier in the same script | |

All twelve validation properties are proved with `:prove`; none is sampling.

## Mutants (`mutants.sh`)

A control run first confirms that the unmutated example passes the same commands, so a rejection means the
mutant, not a broken command.

| Identifier | Mutant | Expected and observed |
|---|---|---|
| M001 to M004 | Σ0 rotate 13 → 12; Σ1 25 → 26; σ0 `x >> 3` → `rotr(x, 3)`; σ1 `x >> 10` → `x >> 11` | Rejected by SAW (counterexample) |
| M005, M006 | `Ch` uses `y` for `z`; `Maj` drops `y & z` | Rejected |
| M007 | The `rotr` helper shifts by `31 - n` | Rejected at its first user |
| M008 to M010 | `T1` with `^ k` for `+ k`; `T1` calls `Ch(e, g, f)`; `T2` calls Σ1 | Rejected; the helper proofs still pass |
| M011 | Σ0 rotate 2 → 0, so the C shifts by 32 | Rejected at `-O0` as undefined behavior (`Poison value created`).  At `-O1` clang folds it into `llvm.fshl`, SAW sees no UB, and rejects it only for the wrong value |
| M012 | `Maj` with `\|` for `^` | Survives: equivalent, by `maj_majority` (P006) |
| M013 | `T2` calls `Maj(a, c, b)` | Survives: equivalent, by `maj_symmetric` (P007) |
| M101 to M106 | The same kinds of slip in `SHA256Sigma.cry` | Each fails validation; P001 catches every one, and σ0, σ1 slips are caught only by P001 and P012, since round 0 never uses the message schedule |

## Out of scope

- The rest of SHA-256 in C: padding, the message schedule, the compression loop, and byte order appear only in
  the Cryptol and in `fips_test.c`, and are not proved by SAW.
- Compilations other than the two `run.sh` names, and security properties.
