---
name: everparse-3d
description: EverParse/3d turns a `.3d` description of a binary message format into C validators, and proves in F* that each is memory safe, free of arithmetic overflow and double fetches, allocates nothing, and accepts exactly the inputs the description allows. Load when describing a packet, wire, or file format in 3d, running everparse.sh, or building a decoder, codec, or input filter on 3d validators. Not for serializers or encoders, which 3d does not generate, for checking a hand-written parser, or for EverParse's ASN.1, CBOR, or TLS-style frontends.
---

# EverParse/3d: verified validators for a wire format

3d is a C-like language for describing binary formats: integers of fixed
width and byte order, structs, value constraints, tagged unions, and arrays
sized in bytes.  `everparse.sh` translates a description to F\*, proves the
generated validators correct, and extracts them to C.  The proof covers the
validator in `<Module>.c`: it reads nothing outside its input, overflows no
integer, reads no byte twice, allocates nothing, and accepts an input
exactly when the description allows it.

That last guarantee is relative to the description.  EverParse proves that
the C matches the `.3d`; nothing proves that the `.3d` matches the standard.
And the code around the validator is not covered: the generated wrappers,
and whatever glue the caller writes.  Two wrapper behaviors and two
language limits make a validator look stricter than it is, and none of them
is reported.  An agent that reports "EverParse verified the parser" without
testing the description against independent cases, or that calls the
wrong wrapper, will claim a property the code does not have.  This skill
exists to stop that.

## Invocation

```bash
everparse.sh --version                         # record it; the NDIST server has 2026.11.28
everparse.sh --complete_wrappers Pkt.3d        # verify Pkt.3d, extract C, emit both wrappers
everparse.sh --no_batch Pkt.3d                 # translate to F* only: a fast syntax and type check
everparse.sh --no_batch --z3_test Pkt._T --z3_witnesses 2 Pkt.3d   # test inputs for struct _T
timeout 900 everparse.sh --complete_wrappers Pkt.3d   # the form to use: every run bounded
```

| Command | Does | Its success line | What that line establishes |
|---|---|---|---|
| `everparse.sh Pkt.3d` | Translates, verifies in F\*, extracts C | `EverParse succeeded!` | `Pkt.c` is proved to validate exactly what `Pkt.3d` describes |
| `everparse.sh --no_batch Pkt.3d` | Translates only, in under a second | exit 0, and no `(Error)` line | The description parses and type-checks.  Nothing is proved: an unguarded subtraction passes it |
| `--complete_wrappers` | Also emits `PktCheckComplete<T>` for each entrypoint | as above | The extra wrapper refuses trailing bytes |
| `--z3_test Pkt._T` | Asks Z3 for inputs `_T` accepts and rejects | `.dat` files named `witness.N.POS...` and `witness.N.NEG...` | Test inputs, chosen by the description's own semantics |
| `--z3_diff_test A._T,B._T` | Asks Z3 for inputs on which two descriptions differ | `.dat` witnesses | A difference, or none found |

Files are named after their module, which must start with a capital letter:
`Pkt.3d` gives `Pkt.c`, `Pkt.h`, `PktWrapper.c`, `PktWrapper.h`,
`EverParse.h`, and `EverParseEndianness.h`, plus F\* intermediates
(`.fst`, `.fsti`, `.checked`) in the current directory.  The caller must
define `void PktEverParseError(const char *type, const char *field, const char *reason)`:
the wrappers call it with the failure they recorded.

## Syntax

```c
#define OP_DATA 3                                   // constants
#define TAG_LEN 32

typedef struct _Opt(UINT16 max, mutable UINT16 *count)   // parameters; mutable = out-parameter
{
  UINT8 first { first != 0 }                        // a constraint on this field
  {:on-success                                      // an action, run after the field validates
     var n = *count;
     if (n < max) { *count = n + 1; return true; } else { return false; }
  };
  UINT8 rest[:zeroterm];                            // octets up to and including a zero
  UINT8 value[:zeroterm];
} Opt;

typedef struct _Data(UINT32 size, UINT16 max_payload)
  where (size >= 4 && size - 4 <= max_payload)      // checked before any field
{
  UINT16BE block;                                   // big-endian; UINT16 is little-endian
  UINT8 payload[:byte-size size - 4];               // array sizes are in bytes
} Data;

casetype _Body(UINT16 op, UINT32 size, UINT16 mp)   // a union chosen by a value
{
  switch (op) {
    case OP_DATA: Data(size, mp) data;
    case 4:       UINT16BE ack;
  }
} Body;

entrypoint                                          // exposed as PktCheckPacket
typedef struct _Packet(UINT32 size, UINT16 mp)
{
  UINT16BE op { op == OP_DATA || op == 4 };
  Body(op, size, mp) body;
} Packet;
```

Array forms: `T f[:byte-size n]`, and `T f[n]` for one-byte `T`;
`UINT8 f[:zeroterm]` and `[:zeroterm-byte-size-at-most n]`;
`UINT8 f[:consume-all]`, for byte arrays only; and
`T f[:byte-size-single-element-array n]`.  A size is any expression over
parameters and earlier fields.  Arithmetic is on machine integers, and F\*
must prove each operation cannot overflow or underflow: guard with `&&`,
whose right side is checked assuming its left.  In an action, `field_pos`
and `field_ptr` must be bound with `var` before use.  Comments in
`/*++ ... --*/` before a declaration are copied into the C.

## Procedure

1. Locate the normative sources.  For PQ-TFTP that is
   `pq-tftp/icd/03-requirements.md`, the design decisions in
   `pq-tftp/icd/06-design.md`, the C header the validator will sit behind,
   and the RFCs under `pq-tftp/standards/rfc/`.  Record each requirement's
   identifier and the octets it constrains.
2. List what the format needs that 3d cannot say before writing any of it:
   relations between array elements (uniqueness, ordering), a size that is
   the bytes left after a variable-length field, typed failure codes, and
   encoding.  Each goes to the caller, and each is named in the
   description's header comment.
3. Write one struct per message shape, one `casetype` for the dispatch, and
   one `entrypoint` for the datagram.  Give every bound a parameter rather
   than a literal when the standard makes it negotiable.  Never name a
   parameter `base` or `len`.
4. `everparse.sh --no_batch` until it exits 0 with no `(Error)` line, then
   `everparse.sh --complete_wrappers` until it prints `EverParse succeeded!`.
5. Write the caller: call the `Complete` wrappers, pass every parameter,
   define `<Module>EverParseError`, and do each check step 2 assigned to the
   caller.  Compile with `-Wall -Wextra -Werror`.
6. Run independent cases through the caller: the project's trace corpus if
   it has one, and cases written from the standard otherwise.  Each case
   says accept or reject; a case the description cannot decide, by step 2,
   is reported as a gap, never as a pass.
7. For the most important constraints, write a mutant: the description with
   the defect the requirement forbids, in one line.  Its run must disagree
   with the cases, and only on the cases about that constraint.
8. Put every step in a script that reads what the tools print, runs each
   under `timeout` and a memory limit, and fails on any surprise.  Commit
   the script and its output.

## Acceptance

The work is done when the committed script reports, under its stated time
and memory bounds:

- [ ] `EverParse succeeded!` for the description and for every mutant
- [ ] the caller compiled with `-Wall -Wextra -Werror` and no diagnostics
- [ ] every independent case agrees, or is a named gap traced to a limit listed in step 2
- [ ] every mutant disagrees, and only on the cases about its constraint
- [ ] what the tools print, never an exit status alone, as the basis of its result

and, in the description and its README:

- [ ] every struct and constraint cites the requirement, criterion, or RFC section it captures
- [ ] every check left to the caller is listed, with the requirement it serves
- [ ] the trusted base is stated: F\*, KaRaMeL, Z3, the C compiler, and the unverified glue

## Prohibitions

Never:

- call `<Module>Check<T>` on a whole message.  It accepts a valid message
  followed by any trailing bytes; a two-byte record followed by junk passed
  it in our tests.  Use `<Module>CheckComplete<T>`, from
  `--complete_wrappers`, unless trailing bytes are intended.
- report the proof as a proof that the parser meets the standard.  It
  proves the C matches the `.3d`.  Only independent cases connect the
  `.3d` to the standard.
- count a case the description cannot decide as agreeing.  A validator
  that cannot see duplicate names accepts the duplicate; that is a gap.
- pass a size parameter that is not the true length of what it describes.
  The validator trusts its parameters.
- claim the glue is verified.  The wrappers, the error callback, and
  everything the caller does after the validator returns are ordinary C.
- widen a type or drop a constraint to make verification pass without
  saying, in the README, what the description no longer refuses.
- report success on the strength of reading the description.  The
  verifier and the cases decide.

If the description will not verify, say so, with EverParse's last error.
An honest failure is a result.

## Traceability

```c
/* PQT-REQ-104, PQT-SC-104.3; RFC 1350 sec. 5, RFC 2348:
 * DATA carries 0 to max_payload octets. */
typedef struct _Data(UINT32 size, UINT16 max_payload)
  where (size >= 4 && size - 4 <= max_payload)
```

Each struct, constraint, and `where` clause carries the identifiers it
captures in the comment above it.  The README carries the same as a table,
with a column naming the cases that exercise each one, and a row for every
requirement the description does not capture.  A constraint without its
citation is not finished.

## Failures

| EverParse prints | It means | Do this |
|---|---|---|
| `Fatal error: exception Failure("Input file name p.3d must start with a capital letter")` | The module name is the file name, and it must be capitalized | Rename the file to `P.3d` |
| `File ./P.3d does not have an entry point or an exported definition, exiting` | No `entrypoint`, so nothing would be emitted | Mark the message type `entrypoint` |
| `./P.3d:90:32: syntax error` | A parse error at that position, with no more detail | Look at that column.  In an action, bind `field_pos` or `field_ptr` with `var` first |
| `This ':consume-all field returns P.Opt(...) instead of UINT8 or UINT8BE` | `[:consume-all]` takes byte arrays only | Size the array with `[:byte-size e]` from a parameter, or take the octets raw and validate them with a second entrypoint |
| `Cannot verify u32 subtraction` and `Also see: ./P.3d(4,28-4,28)` | F\* could not prove an expression at that position stays in range | Guard it: a `where` clause, or an earlier conjunct of the same `&&` |
| `error: redefinition of parameter ‘len’` from gcc, in `PWrapper.h` | A 3d parameter named `len` collides with the wrapper's own | Rename the parameter; avoid `base` too |
| `undefined reference to` `PEverParseError` from the linker | The caller did not define the error callback | Define `void PEverParseError(const char *, const char *, const char *)` |
| `Fatal error: exception Failure("do_test: parser P.T not found")` | `--z3_test` names a parser by its struct tag | Use `P._T`, the name after `struct` |
| type `_T`, field `f`, reason `constraint failed`, through your callback | Field `f` of struct `_T` broke its constraint | Expected for a bad input.  `not enough data` is a short input; `action failed` is an action that returned false; `__precondition` is a `where` clause; `.element` is an array element |
| type `_T`, an empty field, reason `unexpected trailing bytes` | A `Complete` wrapper found octets after a valid message | Expected when the input has them |

## Strategy

- `--no_batch` first.  It answers in a tenth of a second, and catches
  syntax, type, and `[:consume-all]` errors, but no arithmetic: an
  unguarded subtraction passes it.  Verification takes from
  fifteen seconds for a two-field struct to three and a half minutes for a
  ten-case datagram format, at up to 1.8 GB.
- Put every bound the standard leaves negotiable in a parameter.  The same
  validator then serves every negotiated value, and the cases can vary it.
- When a size depends on bytes left after a variable-length field, split
  the format at that field: the first entrypoint takes the rest as
  `UINT8 rest[:consume-all]` and hands back `field_pos` through a
  `mutable` parameter, and the caller validates the rest with a second
  entrypoint whose size is a parameter.
- Use actions for counting and bounds across elements; they run inside the
  verified validator.  Leave comparisons between elements to the caller.
- `--z3_test` gives fresh accept and reject inputs on small descriptions.
  On a ten-case format with a 1088-octet field, `--z3_diff_test` found
  nothing within 600 s; bound it, and do not wait on it.

## Additional resources

- `PRELUDE.md` holds the domain knowledge behind this skill: the
  vocabulary, the conventions, every trap with the test that showed it, and
  how to judge a result.
- `work/f2/kiniry-everparse/` is a worked example: the PQ-TFTP datagram
  formats of part F2, run against the F2 traces, with a mutant.  Open it
  before writing a first description.
- On the NDIST server the package is `/opt/ndist/everparse/2026.11.28/`.
  The language reference and the user manual are `doc/3d-lang.rst` and
  `doc/3d.rst` in https://github.com/project-everest/everparse at tag
  `v2026.11.28`.

## Examples

**Triggers this skill:** "Describe the TFTP RRQ and DATA formats in 3d and
generate a verified validator for the F2 codec."

**Does not trigger this skill:** "Prove in F\* that my hand-written TFTP
encoder round-trips."

Written for NDIST 2026 as a participant's example of `templates/SKILL.md`.
Every EverParse behavior it states was observed with EverParse 2026.11.28 on
the NDIST server on 2026-12-08; `PRELUDE.md` gives the test that showed
each one.
