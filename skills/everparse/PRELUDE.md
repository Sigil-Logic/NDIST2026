---
name: everparse-3d-prelude
description: Domain knowledge for describing binary formats in EverParse/3d and judging what its verified validators do and do not establish. Loaded alongside the everparse-3d skill.
---

# EverParse/3d prelude

What you would tell a new student on their first day with EverParse.

## Vocabulary

A *description* is a `.3d` file: constants, types, and the entrypoints
that become C functions.  Its *module* name is its file name, which must
start with a capital letter: `lower.3d` stopped at once with `Input file
name lower.3d must start with a capital letter`.

A *validator* reads a byte buffer and answers whether it begins with a
value of a type, and how many bytes that value took.  It does not build a
value: it checks in place, and *actions* copy out whatever the caller
needs, such as a field's value or its offset.  3d generates validators
only.  It generates no serializer, so encoding and the round trip are
always the caller's.

An *entrypoint* is a type the C API exposes.  For each one the wrapper file
has `<Module>Check<T>(params..., base, len)`, which accepts a valid value
followed by any bytes, and, with `--complete_wrappers`,
`<Module>CheckComplete<T>`, which refuses trailing bytes.  Underneath both is
`<Module>Validate<T>`, which returns the position reached or an error.

A *constraint*, `{ e }` after a field, is a Boolean condition over that
field, earlier fields, and parameters.  A *`where` clause* is a condition on
the parameters, checked before any field; its failure is reported at the
field `__precondition`.

A *parameter* is a value the caller passes in.  A `mutable` parameter is a
pointer the description's actions write through: an out-parameter.

An *action*, `{:on-success ... }` or `{:act ... }` after a field, runs after
the field validates.  It can read the field, read and write `mutable`
parameters, and fail validation by returning `false`.  Actions are inside
the verified validator.

A *`casetype`* is a union selected by a value, usually an earlier field
passed in as a parameter.

The *trusted base* is everything a result relies on without proof: F\*,
KaRaMeL, Z3, the C compiler, the assumptions EverParse's libraries state,
the generated wrappers, and the caller's glue.

## Conventions

One struct per message shape, named `typedef struct _T { ... } T;`.  The
struct tag, `_T`, is the name errors report and the name `--z3_test` takes.

Integers on the wire are big-endian in most protocols: write `UINT16BE` and
`UINT32BE`.  Plain `UINT16` is little-endian.

Every bound the standard leaves negotiable (a block size, an option limit,
a feature flag) is a parameter, so one validator serves every negotiated
value.

The comment above each struct and constraint cites what it captures.  The
header comment of the description lists what it does not capture, and who
checks that instead.

## Traps

Each of these was observed on the NDIST server with EverParse 2026.11.28 on
2026-12-08.

**The plain wrapper accepts trailing bytes.**  A two-byte record followed by
a junk byte: `ProbeCheckPair` returned true, and `ProbeCheckCompletePair`
returned false, reporting `unexpected trailing bytes`.  For a datagram, use
the `Complete` wrapper.

**`[:consume-all]` takes byte arrays only.**  An array of option structs
that should run to the end of the datagram was refused before verification:

```
This ':consume-all field returns Tftp.Option(max_options, count) instead of UINT8 or UINT8BE
```

An array of structs is sized with `[:byte-size e]`, and `e` is an
expression over parameters and earlier fields.  The bytes left after a
zero-terminated string are neither.  The way through is to split: take the
rest as `UINT8 rest[:consume-all]`, record its offset with an action, and
validate it with a second entrypoint whose size the caller passes.

**Arithmetic must be proved in range.**  `UINT8 payload[:byte-size size - 4]`
with no guard on `size` failed verification:

```
* Error 19 at Sub.fst(21,2-45,11):
  - Cannot verify u32 subtraction
  - The SMT solver could not prove the query.
  - Also see: ./Sub.3d(4,28-4,28)
```

With `where (size >= 4 && size - 4 <= max_payload)` it verified.  The right
side of `&&` is checked assuming the left.

**Parameter names can collide with the wrapper's.**  A parameter named
`len` produced a wrapper with two parameters named `len`:

```
LenpWrapper.h:19:58: error: redefinition of parameter ‘len’
```

EverParse itself reported success.  The wrapper's own parameters are
`base` and `len`.

**The caller owns the error callback.**  Without a definition of
`<Module>EverParseError`, the link failed: `undefined reference to`
`CbEverParseError`.

**Actions bind before they assign.**  `{:act *options_at = field_pos; }`
was a syntax error, `./Tftp.3d:90:32: syntax error`, pointing at
`field_pos`.  `{:act var at = field_pos; *options_at = at; }` verified.

**No entrypoint, no output.**  A description without `entrypoint` stopped
with `File ./Probe.3d does not have an entry point or an exported
definition, exiting`.

**What a rejection reports.**  The default handler records one failure, as
type, field, and reason, and the wrapper passes it to the callback.  Seen
on the F2 traces: `_Packet.op: constraint failed` for an unknown opcode,
`_Option.value: not enough data` for an unterminated value,
`_Data.__precondition: constraint failed` for an oversized payload,
`_OptionList.options.element: action failed` for one option too many, and
`_Packet.` with `unexpected trailing bytes` for an ACK of five octets.  The
location is useful for a typed failure code, but the mapping from location
to code is the caller's to write.

**`--z3_test` names parsers by struct tag.**  `--z3_test Probe.Pair` failed
with `do_test: parser Probe.Pair not found`; `Probe._Pair` produced two
positive and two negative witnesses.

**Test generation does not scale to every description.**  `--z3_diff_test`
between the F2 description and its mutant, a ten-case format with a
1088-octet field, produced no witness within 600 s.

## Costs

| Description | `everparse.sh` time | Peak memory |
|---|---|---|
| One struct, two fields | 15 s | 1.2 GB |
| The F2 datagram formats: 13 types, a ten-case `casetype`, arrays up to 1088 octets | 210 s | 1.8 GB |

Translation errors (syntax, types, `[:consume-all]` misuse) appear in well
under a second, before any proof starts.  `--no_batch` stops there: on the
one-struct description it took 0.08 s and exited 0, and it exited 0 just
as fast on the unguarded subtraction above, which only the full run
rejects.

## Judging a result

`EverParse succeeded!` says that the C validator does exactly what the
description says, safely.  It says nothing about whether the description
says what the standard says.  That needs independent cases: a trace corpus,
the standard's own examples, or cases written from the standard before the
description was.

Count three outcomes, never two.  A case agrees, disagrees, or falls in a
gap: a check the description was never meant to make, such as duplicate
names, which the README assigns to the caller.  A gap counted as agreement
hides exactly the defects the caller must still prevent.

A mutant that changes one line and disagrees only on the cases about that
line shows that the cases test the constraint.  A mutant that no case
notices shows that they do not.

The glue is the weakest part.  Size parameters, the choice of wrapper, the
second entrypoint of a split format, and every check left to the caller are
ordinary C, and a mistake there voids the proof's meaning without touching
the proof.
