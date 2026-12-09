# Domain · The PQ-TFTP domain model in GF and a type-logical grammar

**Status**: Experimental
**Date**: 2026-12-08
**Issue**: the epic, [#4](https://github.com/Sigil-Logic/NDIST2026/issues/4); no part's issue covers the vocabulary
**Tools**: GF 3.12, Lean 4.36.0, Alloy 6.2.0, Python 3
**Source**: [`pq-tftp/icd/02-domain.md`](../../../pq-tftp/icd/02-domain.md), version 0.1.0, PQT-DOM-001 to PQT-DOM-065

---

Layer 2 of the Digital ICD is a semi-formal domain model: 65 terms, each
with a meaning written in English.  A formal model of it can translate
those meanings into logic by hand.  This directory formalizes the English
instead.  It writes the glossary's claims, with a few probes, as 116
sentences of a controlled English, gives that language two grammars, and has each grammar
read every sentence into Alloy's logic on its own:

- a grammar in [GF](https://www.grammaticalframework.org/), the
  Grammatical Framework, whose abstract syntax is indexed by the domain's
  sorts, so that GF's type checker is the domain model's sort checker; and
- a type-logical grammar, the Lambek calculus, written in Lean 4, in
  which a reading of a sentence is a proof that its words make a sentence,
  and the reading's meaning is that proof's Curry-Howard term.

The two grammars share the lexicon and nothing else.  On every sentence
they give the same readings, as Alloy formulas, character for character.
The readings of the definitional sentences are the domain theory, and
Alloy checks it.  All of it passes ([`RESULTS.md`](RESULTS.md)).

Eight sentences keep the glossary's own wording, and each is a finding.
Six of them have no reading at all: each asks a word to be said of a
thing of the wrong sort, and both grammars say which word and which sorts.
The other two read, and Alloy shows that each contradicts the rest of the
glossary.

No part is specified here.  An Alloy model of the same glossary
(`work/domain/kiniry-alloy/`, in its own pull request) formalizes the
meanings by hand; this one starts from the words.

## The method

Formal domain engineering from the words up is six steps.

1. **Fix the sorts.**  List the kinds of thing the glossary talks about,
   each disjoint from the others: 43 sorts, from `Transfer` and `Packet` to
   `Slot` and `Claim`, with `Num` for numbers.  A kind of a kind (a read is
   a transfer, an RRQ is a request) is a noun that denotes a subset of its
   sort, as `sig Read in Transfer` does in Alloy.  The first lesson below
   says why.
2. **Write the lexicon, one line per sense.**  Each content word has a
   category, the sorts it relates, the Alloy symbol it denotes, and the
   entry it comes from.  A word with two senses has two lines: *endpoint*
   is a party to a transfer (PQT-DOM-002's first sentence) and, in the C
   API, a transport address (its second).
3. **Write each claim as a sentence of the controlled language.**  Keep
   the glossary's wording where the language allows it.  Each sentence
   names its entry and says how many readings it should have, in the
   controlled language and in ordinary English.
4. **Read each sentence with both grammars, and compare.**  Each grammar
   finds every sense of every word and every way the words combine.  The
   readings must agree, and their number must be the one the corpus says.
5. **Let the sorts decide.**  A sentence whose every reading is ill sorted
   is a category mistake.  If it is the glossary's wording, it is a
   finding: the corpus keeps it, expecting no reading, and adds a
   rewording that reads.
6. **Check the theory.**  Alloy checks that the definitional sentences
   have an instance in which every kind of thing exists; that each finding
   that does read contradicts them, while they allow the situation it is
   about; and which of the readings English adds follow from them.

## The controlled language

Each construction has one reading.  An object is read in the scope of
its subject, as it is written (surface scope).  The table gives each
construction's GF function and the Alloy it means.

| Construction | GF | Example | Alloy |
|---|---|---|---|
| Determiner and noun | `DetCN` | *every transfer*, *no ERROR*, *exactly two copies* | `all`, `some`, `no`, `one`, `lone`, or a count |
| Determiner and relational noun | `DetRN` | *every full block of T* | `all x: Octets \| x in T.fullBlocks implies ...` |
| *has* | `HasRN`, `HasFRN` | *has exactly one initiator* | `one x.initiator` |
| Transitive verb | `V2NP` | *moves exactly one file* | `one y: File \| x -> y in moves` |
| Intransitive verb | `UseV1` | *gives up* | `x in GaveUp` |
| Copula | `IsCN`, `IsAdj`, `IsTerm`, `IsRNOf`, `IsCmp` | *is a request*, *is final*, *is port 69*, *is an endpoint of T*, *is at least 8* | `in`, `=`, `>=` |
| *the R of t*, functional | `TheFRN` | *the initiator of T* | `T.initiator` |
| *the R of t*, otherwise | `TheRN` | *the endpoint of T* | `one T.endpoints and ...` |
| Adjective | `AdjCN` | *malformed datagram* | `x in Malformed and ...` |
| Relative clause | `RelVP`, `RelSlash` | *that moves a protected file*, *that the device accepts* | `... and ...` |
| Negation | `NegCl` | *does not write*, *is not* | `not`, under the subject |
| Conjunction | `AndVP` | *has exactly one name and has exactly one value* | `and` |
| Binder | `ForEvery` | *for every transfer T, ...* | `all T: Transfer \| ...` |
| Condition | `OnlyIf` | *A only if B* | `A implies B` |

*The R of t* has two meanings, and the lexicon decides which.  A relational
noun marked functional (`rnf`) gives each owner one value, and *the R of t*
names it.  Any other relational noun (`rn`) can give an owner several, and
*the R of t* describes the one value, as Russell read descriptions: it says
that there is exactly one, and then says the rest of the sentence of it.

## Two grammars

**GF.**  `gf/DomainCat.gf` declares the categories, each indexed by the
sorts it is about: `NP Sort`, `V2 Sort Sort`, `RN Sort Sort`.  The
constructions in `gf/Domain.gf` take the sorts as arguments,

```haskell
V2NP : (s, t : Sort) -> V2 s t -> NP t -> VP s ;
```

so a verb whose object is an image takes only a noun phrase about images.
`gf/DomainEng.gf` and `gf/DomainCatEng.gf` give the English as plain
strings, with number for *exactly two* and *a* or *an* chosen by the next
word.  The Resource Grammar Library is not used, since the controlled
language has one form for each construction.  `gen.py` writes
`gf/DomainLex.gf` and `gf/DomainLexEng.gf`, one function per sense, from the
lexicon.  GF parses each sentence, typechecks every tree, and linearizes
each tree back to English, which must give the sentence again.  When a
sentence parses and no tree typechecks, GF says which sorts clashed:

```text
Couldn't match expected type CN Packet against inferred type CN Octets
```

GF's trees are abstract syntax, with no meaning of their own.
`check.py`'s `interpret` gives each construction its meaning, as the table
above says.

**The type-logical grammar.**  `tlg/` is a Lean 4 program.  A word's
category is built from atoms (`np`, `n`, `c` for a clause, and eleven
more) with two slashes: `b/a` takes an `a` on its right to make a `b`, and
`a\b` takes it on its left.  A transitive verb is `(np\c)/np`.  Each
lexical entry pairs a category with a meaning of that category's semantic
type (`Σ A : Tp, A.den`), so an entry whose meaning does not fit its
category does not compile.  A derivation of a sequent `Γ ⊢ A` is a value
of the indexed type `D Γ A`, and `D.sem` reads it as a function from the
words' meanings to the sentence's.  `prove` is the standard goal-directed,
focused proof search for the calculus.  A quantified noun phrase has one
category for each position it can fill: subject, object of a finite verb,
and object of the base form after *does not*.  The English mode adds a
fourth, an object at the end of a clause with scope over the whole clause,
`(c/np)\c`.

The sorts are in the meanings, and not in the categories.  A term carries
its sort, and a relation asked about a term of the wrong sort gives an
atom `BAD[...]` that says which.  So the type-logical grammar tells two
things apart: a sentence with no derivation, which is outside the
language, and a sentence whose derivations are all ill sorted, which is a
category mistake.  In [`RESULTS.md`](RESULTS.md), a TLG count of `0 (1)`
means one derivation and no well-sorted reading.

**Why two.**  The grammars are independent: a dependently typed abstract
syntax against a proof theory, Python against Lean.  What they share is
`lexicon.tsv` and the specification of each construction's meaning.  Their
agreement on all 116 sentences is evidence that each reading belongs to
the language, and is not an accident of one program.  Three deliberate
faults, each run through `check.py`, were each caught:

| Fault | Caught by |
|---|---|
| In the GF interpreter, *at most one* means *exactly one* | D047.1: the grammars disagree |
| The corpus expects one English reading of D001.3 | D001.3: two English readings |
| The lexicon lets a device accept epochs | F045.1 reads; D043.1 and D044.1 lose their readings |

## The ontology

The 43 sorts are in `lexicon.tsv`, each with the entry that introduces it.
The lexicon has 179 senses: 61 nouns, 35 transitive verbs, and the
adjectives, intransitive verbs, relational nouns, names, variables, and
numerals.  Besides the nouns that are also relational (*a mode*, *the mode
of a request*), ten words have senses about different sorts:

| Word | Senses |
|---|---|
| *endpoint* | a party (`Endpoint`); a transport address (`Address`) |
| *secret* | of a key; of a session id |
| *outcome* | of a transfer; of an exchange |
| *accepts* | an OACK accepts an option; agreed parameters accept an option; a device accepts an image |
| *carries* | a DATA carries a block; a datagram carries a packet |
| *yields* | an encapsulation yields a ciphertext; it yields a shared secret |
| *changes* | an exchange changes a key; a step changes a build parameter |
| *calls* | a part calls an element; a step calls a part |
| *runs* | a program runs a program; a trace runs a part |
| *boots* | a device boots a slot; an activity boots a slot |

Both grammars try every sense, and the sorts choose.  In RESULTS.md, a TLG
count such as `1 (3)` (D043.1) is a sentence with three derivations, one
per sense of *accepts*, of which one is well sorted.

`gen.py` also writes the Alloy signature, `alloy/vocabulary.als`: a
signature per sort, a field per relation, a subset signature per noun,
adjective, and intransitive verb, and a singleton per name.  It states no
constraint.  Every constraint is a sentence, and `check.py` writes them to
`alloy/theory.als`, one predicate per sentence, with the commands.

## Findings

Each finding is a sentence of the corpus that keeps the glossary's
wording, with the sentence that rewords it where the controlled language
can say it.

**F009.2 (PQT-DOM-009): a block is not a number.**  "A full block is
exactly the agreed blksize."  As *for every transfer T, every full block
of T is the blksize of T*, it has no reading: a block is octets, and the
blksize is a number.  GF: `Couldn't match expected type VP Octets against
inferred type VP Num`.  The entry means the block's length.  D009.3: *for
every transfer T, for every block B, B is a full block of T only if the
length of B is the blksize of T.*

**F008.5 (PQT-DOM-008): a request is not a transfer.**  "Opcode 1 (RRQ,
a read)".  *Every RRQ is a read* has no reading: an RRQ is a packet, and
a read is a transfer (PQT-DOM-012: "a firmware update is a read").  GF:
`Couldn't match expected type VP Packet against inferred type VP
Transfer`.  The entry means the request that opens a read.  D008.6: *for
every read T, the request of T is an RRQ.*

**F021.1 (PQT-DOM-021): a final block is a packet.**  The entry defines
*final block* as "the DATA (or ADATA) whose payload is shorter than the
agreed blksize", while PQT-DOM-009 defines a block as the octets a DATA
carries.  *Every final block is a DATA* has no reading: *final* is said of
packets, and *block* names octets.  GF: `Couldn't match expected type CN
Packet against inferred type CN Octets`.  The term's head noun names one
sort and its definition another.  D021.2 says what the entry means: *every
DATA that carries an empty block is final.*

**F026.2 (PQT-DOM-026): a transfer has two endpoints.**  "**Abandoned**:
this endpoint gave up because its retransmissions were exhausted."  Said of
a transfer, as *for every transfer T, the outcome of T is abandoned only if
the endpoint of T gives up*, it has one reading, and *the endpoint of T*
in it says that T has exactly one endpoint.  PQT-DOM-002 gives it two
(D002.1).  Alloy finds an instance of the theory with an abandoned
transfer (`Control_sF026_2`) and none once F026.2 is added
(`Finding_sF026_2`): read literally, the entry says no transfer is ever
abandoned.  "This endpoint" is the end whose view of the transfer the
outcome is, which the glossary does not define.  D026.2: *... only if an
endpoint of T gives up.*  The Alloy model's
`Finding_ATransferHasOneOutcome` comes to the same entry from PQT-DOM-001:
there each endpoint has an outcome of its own.

**F033.1 (PQT-DOM-033): two things authenticate the server.**  The key
confirmation "is the only thing that authenticates the server", and the
handshake "authenticates the server to the device" (PQT-DOM-029).  As
*every exchange that authenticates the server is a key confirmation*, with
D029.2 (*every handshake authenticates the server*) and D033.3 (*no
handshake is a key confirmation*), Alloy finds no instance with a
handshake (`Finding_sF033_1`), though the theory without it has one
(`Control_sF033_1`).  The handshake authenticates the server by the key
confirmation its KEMREPLY carries; the entries say so in two ways that do
not fit together.  D033.2 keeps what both mean: *every key confirmation
authenticates the server.*

**F045.1 (PQT-DOM-045): a device does not accept epochs.**  "The lowest
security epoch a device accepts or boots."  As *the rollback floor of the
device is an epoch that the device accepts*, it has three derivations, one
for each sense of *accepts*, and none is well sorted: an OACK accepts
options, agreed parameters accept options, and a device accepts images.
GF names all three clashes.  The entry means the epochs of the images a
device accepts, and D044.1 says so: *for every image I, the device accepts
I only if the epoch of I is at least the rollback floor of the device.*
D045.2 gives the device its one floor.  F045.3 tries the entry's other
verb: *the rollback floor of the device is an epoch that the device
boots* has no reading either, since a device boots slots (PQT-DOM-052,
053, 055).

**F055.2 (PQT-DOM-055): a slot is not a number.**  Recovery is chosen
when "no valid slot is at or above the floor".  As *no valid slot is at
least the rollback floor of the device*, it has no reading: a slot is
compared with an epoch.  GF: `Couldn't match expected type VP Slot
against inferred type VP Num`.  The entry means the epoch PQT-DOM-050
records for each slot, as PQT-DOM-054 says it: "if its epoch is below
the new floor".

Three probes show the sorts at work where the glossary has no error.

- **P002.5**, *every endpoint has exactly one port*: two derivations, one
  for each sense of *endpoint*.  Only a transport address has a port, so
  one is well sorted, and it is about addresses.  The Alloy model's
  `Finding_EndpointHasOneTransportAddress` is about the same two senses.
- **P011.2**, *every direction is a mode*: no reading.  PQT-DOM-011 says
  that a mode "does not say which way data flows; that is direction", and
  the sorts make the confusion unsayable.
- **P048.2**, *the active slot of the device is a slot that holds an image
  that the device boots*: four derivations, since the last relative clause
  can attach to *slot* or to *image*, and *boots* has two senses.  The one
  well-sorted reading boots the slot.

## What English adds

English lets an object at the end of a clause take scope over the
subject.  *Every transfer moves exactly one file* can also mean that one
file is moved by every transfer.  The controlled language and GF read
only the first; the type-logical grammar's English mode finds both.  It
finds a second reading for 22 of the definitional sentences, all of them
listed at the end of RESULTS.md, and for no others.

For 19 of the 22, Alloy finds an instance of the theory in which the
second reading is false (`Wide_` commands).  A reader who took that
reading would believe something the glossary does not say.  For the other
three, the second reading follows from the theory:

- D017.1, *no ERROR refuses an option*, since pqsid is an option;
- D047.1, *every slot holds at most one container*, and
- D055.1, *no recovery boots a slot*, since the device has two slots
  (D047.2).

Each has a subject with *no* or *at most one* and an indefinite object.
Under such a subject the wide reading is the weaker one, and it follows
from the surface reading as soon as one thing of the object's sort
exists.  `check.py` records the reason with each.

## Traceability

Each entry of the glossary, the sorts it introduces, its senses in the
lexicon with their GF categories, and its sentences in the corpus.
`check.py` fails if an entry has no sense or no sentence.

| Entry | Term | Sorts | Senses | Sentences |
|---|---|---|---|---|
| PQT-DOM-001 | transfer | Transfer, File | *transfer* (CN Transfer); *file* (CN File); *moves* (V2 Transfer File) | D001.1, D001.2, D001.3, D001.4 |
| PQT-DOM-002 | endpoint | Endpoint, Address | *endpoint* (CN Endpoint); *endpoint* (CN Address); *transport address* (CN Address); *endpoint* (RN Transfer Endpoint); *port* (RN Address Port) | D002.1, D002.2, D002.3, D002.4, P002.5 |
| PQT-DOM-003 | initiator | - | *device* (CN Endpoint); *initiator* (FRN Transfer Endpoint); *the device* (Term Endpoint); *sends* (V2 Endpoint Packet) | D003.1, D003.2 |
| PQT-DOM-004 | responder | - | *server* (CN Endpoint); *responder* (FRN Transfer Endpoint); *the server* (Term Endpoint); *receives* (V2 Endpoint Packet) | D004.1, D004.2 |
| PQT-DOM-005 | sender | - | *sender* (FRN Transfer Endpoint) | D005.1, D005.2 |
| PQT-DOM-006 | receiver | - | *receiver* (FRN Transfer Endpoint) | D006.1, D006.2 |
| PQT-DOM-007 | transfer identifier (TID) | Port | *port* (CN Port); *initiator TID* (FRN Transfer Port); *responder TID* (FRN Transfer Port); *port 69* (Term Port); *goes to* (V2 Packet Port) | D007.1, D007.2 |
| PQT-DOM-008 | request (RRQ, WRQ) | Name | *request* (FRN Transfer Packet); *request* (CN Packet); *RRQ* (CN Packet); *WRQ* (CN Packet); *filename* (FRN Packet Name) | D008.1, D008.2, D008.3, D008.4, F008.5, D008.6 |
| PQT-DOM-009 | block | Octets | *DATA* (CN Packet); *block* (CN Octets); *full* (Adj Octets); *length* (FRN Octets Num); *full block* (RN Transfer Octets); *carries* (V2 Packet Octets) | D009.1, F009.2, D009.3 |
| PQT-DOM-010 | block number | - | *ACK* (CN Packet); *block number* (FRN Packet Num) | D010.1, D010.2, D010.3 |
| PQT-DOM-011 | mode | Mode | *mode* (CN Mode); *mode* (FRN Packet Mode); *octet* (Term Mode); *serves* (V2 Profile Mode) | D011.1, P011.2 |
| PQT-DOM-012 | direction | Direction | *direction* (CN Direction); *read* (CN Transfer); *write* (CN Transfer); *firmware update* (CN Transfer); *direction* (FRN Transfer Direction) | D012.1, D012.2 |
| PQT-DOM-013 | packet, opcode | Packet, Datagram | *packet* (CN Packet); *datagram* (CN Datagram); *opcode* (FRN Packet Num); *carries* (V2 Datagram Packet) | D013.1, D013.2 |
| PQT-DOM-014 | ERROR code | - | *ERROR* (CN Packet); *error code* (FRN Packet Num) | D014.1 |
| PQT-DOM-015 | malformed datagram | - | *malformed* (Adj Datagram); *decodes to* (V2 Datagram Packet) | D015.1 |
| PQT-DOM-016 | option | Option | *option* (CN Option); *name* (FRN Option Name); *value* (FRN Option Name) | D016.1 |
| PQT-DOM-017 | negotiation | Agreed | *set of agreed parameters* (FRN Transfer Agreed); *refuses* (V2 Packet Option) | D017.1, D017.2 |
| PQT-DOM-018 | OACK | - | *OACK* (CN Packet); *accepts* (V2 Packet Option) | D018.1, D018.2 |
| PQT-DOM-019 | blksize, agreed block size | - | *blksize* (FRN Transfer Num) | D019.1 |
| PQT-DOM-020 | lockstep | - | *outstanding packet* (RN Transfer Packet) | D020.1 |
| PQT-DOM-021 | final block | - | *final* (Adj Packet); *empty* (Adj Octets) | F021.1, D021.2 |
| PQT-DOM-022 | retransmission | Activity | *retransmission* (CN Activity); *resends* (V2 Activity Packet) | D022.1 |
| PQT-DOM-023 | retransmission timeout (RTO) | - | *retransmission timeout* (FRN Endpoint Num) | D023.1 |
| PQT-DOM-024 | timer generation | - | *timer event* (CN Event); *generation* (FRN Event Num) | D024.1 |
| PQT-DOM-025 | dally | - | *dally* (CN Activity); *follows* (V2 Activity Packet) | D025.1 |
| PQT-DOM-026 | outcome | Outcome | *outcome* (FRN Transfer Outcome); *gives up* (V1 Endpoint); *outcome* (CN Outcome); *abandoned* (Adj Outcome); *outcome* (FRN Exchange Outcome) | D026.1, F026.2, D026.2 |
| PQT-DOM-027 | trust anchor | Key | *trust anchor* (CN Key); *protocol exchange* (CN Exchange); *secret* (Adj Key); *changes* (V2 Exchange Key) | D027.1, D027.2 |
| PQT-DOM-028 | KEM | - | *shared secret* (CN Key); *ciphertext* (CN Octets); *encapsulation* (CN Exchange); *yields* (V2 Exchange Octets); *yields* (V2 Exchange Key) | D028.1, D028.2 |
| PQT-DOM-029 | handshake | Exchange | *exchange* (CN Exchange); *handshake* (CN Exchange); *establishes* (V2 Exchange Session); *authenticates* (V2 Exchange Endpoint) | D029.1, D029.2, D029.3 |
| PQT-DOM-030 | transcript hash | Hash | *transcript hash* (FRN Exchange Hash) | D030.1 |
| PQT-DOM-031 | session | Session | *session* (CN Session); *session key* (FRN Session Key) | D031.1, D031.2 |
| PQT-DOM-032 | session id (sid) | SessionId | *session id* (CN SessionId); *secret* (Adj SessionId); *session id* (FRN Session SessionId) | D032.1 |
| PQT-DOM-033 | key confirmation | - | *key confirmation* (CN Exchange) | F033.1, D033.2, D033.3 |
| PQT-DOM-034 | transfer nonce | Nonce | *transfer nonce* (FRN Transfer Nonce) | D034.1 |
| PQT-DOM-035 | transfer binding | Binding | *transfer binding* (FRN Transfer Binding) | D035.1 |
| PQT-DOM-036 | transfer keys | - | *data key* (FRN Transfer Key); *ACK key* (FRN Transfer Key) | D036.1, D036.2 |
| PQT-DOM-037 | tag | Tag | *tag* (RN Packet Tag) | D037.1, D037.2 |
| PQT-DOM-038 | ADATA, AACK | - | *ADATA* (CN Packet); *AACK* (CN Packet); *encrypted* (Adj Packet) | D038.1, D038.2 |
| PQT-DOM-039 | authenticated transfer | - | *pqsid* (Term Option); *accepts* (V2 Agreed Option); *authenticated* (Adj Transfer) | D039.1 |
| PQT-DOM-040 | protected file | - | *protected* (Adj File) | D040.1 |
| PQT-DOM-041 | firmware container | Image | *image* (CN Image); *firmware container* (CN Image); *header* (FRN Image Octets); *signature* (FRN Image Octets) | D041.1, D041.2 |
| PQT-DOM-042 | device class | Class | *device class* (FRN Image Class) | D042.1 |
| PQT-DOM-043 | version | - | *version* (FRN Image Num); *running image* (FRN Endpoint Image); *accepts* (V2 Endpoint Image) | D043.1 |
| PQT-DOM-044 | security epoch | - | *epoch* (CN Num); *epoch* (FRN Image Num) | D044.1 |
| PQT-DOM-045 | rollback floor | - | *rollback floor* (FRN Endpoint Num) | F045.1, D045.2, F045.3 |
| PQT-DOM-046 | acceptance verdict | Verdict | *acceptance verdict* (FRN Image Verdict) | D046.1 |
| PQT-DOM-047 | slot | Slot | *container* (CN Image); *slot* (CN Slot); *slot* (RN Endpoint Slot); *holds* (V2 Slot Image) | D047.1, D047.2 |
| PQT-DOM-048 | active slot | - | *active slot* (FRN Endpoint Slot); *boots* (V2 Endpoint Slot); *writes* (V2 Program Slot) | D048.1, P048.2 |
| PQT-DOM-049 | pending slot | - | *pending slot* (RN Endpoint Slot) | D049.1 |
| PQT-DOM-050 | boot control record (BCR) | Record, Copy | *valid* (Adj Slot); *boot control record* (CN Record); *copy* (CN Copy); *sequence number* (FRN Copy Num); *copy* (RN Record Copy) | D050.1, D050.2 |
| PQT-DOM-051 | update agent | Program | *the update agent* (Term Program); *belongs to* (V2 Program Part) | D051.1 |
| PQT-DOM-052 | boot selector | - | *the boot selector* (Term Program); *the bootloader* (Term Program); *runs* (V2 Program Program) | D052.1, D052.2 |
| PQT-DOM-053 | trial boot | - | *trial boot* (CN Activity); *boots* (V2 Activity Slot) | D053.1 |
| PQT-DOM-054 | commit | - | *commit* (CN Activity); *raises* (V2 Activity Num) | D054.1 |
| PQT-DOM-055 | recovery | - | *recovery* (CN Activity) | D055.1, F055.2 |
| PQT-DOM-056 | part | Part | *part* (CN Part); *F1* (Term Part); *F5* (Term Part); *F6* (Term Part) | D056.1 |
| PQT-DOM-057 | component | Component | *name* (CN Name); *component* (CN Component); *is realized by* (V2 Part Component); *realizes* (V2 Component Part); *reports* (V2 Component Name) | D057.1 |
| PQT-DOM-058 | substrate | Element | *substrate element* (CN Element) | D058.1, D058.2 |
| PQT-DOM-059 | driver | - | *driver* (CN Element); *the device driver* (Term Element); *the server driver* (Term Element) | D059.1 |
| PQT-DOM-060 | crypto provider | - | *PQ* (Adj Part); *the crypto provider* (Term Element); *calls* (V2 Part Element) | D060.1 |
| PQT-DOM-061 | step, event, action | Step, Event | *step* (CN Step); *event* (CN Event); *calls* (V2 Step Part); *takes* (V2 Step Event) | D061.1, D061.2 |
| PQT-DOM-062 | trace | Trace, Label | *trace* (CN Trace); *verdict* (FRN Trace Label); *runs* (V2 Trace Part) | D062.1, D062.2 |
| PQT-DOM-063 | build parameter | Parameter | *build parameter* (CN Parameter); *changes* (V2 Step Parameter) | D063.1 |
| PQT-DOM-064 | product-line feature | Feature, Requirement | *requirement* (CN Requirement); *feature* (RN Requirement Feature) | D064.1 |
| PQT-DOM-065 | profile | Profile, Claim | *profile* (CN Profile); *conformance claim* (FRN Profile Claim); *composes* (V2 Profile Part) | D065.1, D065.2 |

## Results

[`RESULTS.md`](RESULTS.md) records a run of `check.py`: for each sentence,
GF's count of typechecked trees, the type-logical grammar's count of
well-sorted readings and of all its readings, its count in the English
mode, and the reading; then Alloy's 27 commands.  Every check passes.
The run is from a Mac.  GF is not installed on the NDIST server, and the
other three tools are.

## Files

| File | What it is |
|---|---|
| `lexicon.tsv` | The sorts and the senses of the words: the one source of the vocabulary |
| `corpus.tsv` | The sentences, each with its entry, kind, and expected readings |
| `gen.py` | Writes the GF lexicon and the Alloy signature from `lexicon.tsv` |
| `check.py` | Runs both grammars and Alloy, compares, and prints RESULTS.md |
| `gf/DomainCat.gf`, `gf/Domain.gf` | The abstract syntax: categories by sort, and the constructions |
| `gf/DomainCatEng.gf`, `gf/DomainEng.gf` | The English |
| `gf/DomainLex.gf`, `gf/DomainLexEng.gf` | The lexicon, generated |
| `tlg/Tlg/Logic.lean` | Formulas, their Alloy text, and the meanings of the determiners |
| `tlg/Tlg/Lambek.lean` | The Lambek calculus: derivations, their meanings, and the search |
| `tlg/Tlg/Lexicon.lean` | Categories and meanings of the words, from `lexicon.tsv` |
| `tlg/Main.lean` | Reads the corpus in both modes |
| `alloy/vocabulary.als`, `alloy/theory.als` | The signature and the theory, generated |

## Running it

From this directory, with GF 3.12, Lean's `elan`, Alloy 6.2, and Python 3:

```bash
GF=gf ALLOY_JAR=/path/to/org.alloytools.alloy.dist.jar python3 check.py > RESULTS.md
```

It takes about two minutes, most of it in Alloy.  The first run also
builds `tlg/`, and `elan` fetches the Lean version `tlg/lean-toolchain`
names.  To try a sentence in GF:

```text
$ cd gf && gf DomainEng.gf
Domain> p "every transfer has exactly one initiator"
UseCl (PredCl Transfer (DetCN Transfer every_Det noun_transfer__Transfer) (HasFRN Transfer Endpoint exactly_one_RDet rnf_initiator__Transfer_Endpoint))
```

To add to the model, add a sense to `lexicon.tsv` or a sentence to
`corpus.tsv`, with the readings you expect, and run `check.py`.

## Lessons

- **In GF, keep the sorts flat.**  The first grammar had subsorts: a
  coercion from `NP Device` to `NP Endpoint`, and then a proof argument
  `Sub s t` that a sort is below another.  GF 3.12 parses with the
  dependent arguments erased and typechecks afterwards.  Erased, the
  coercion is a function from `NP` to `NP`, and the sentences that needed
  it did not parse.  The proof argument was left as an unsolved
  metavariable, which GF accepts without checking.  Disjoint sorts, and
  nouns for the kinds within a sort, avoid both.
- **In the type-logical grammar, put the sorts in the meanings.**  Atoms
  indexed by sort, `np_Transfer` and so on, would multiply the categories
  by 43 and the search with them.  A sort error found in the semantics
  also says which word and which sorts, and keeps a category mistake apart
  from a sentence the grammar does not cover.
- **The lexicon decides what *the* means.**  Whether each transfer has
  exactly one initiator is a fact about the domain, so it is recorded with
  the noun (`rnf`), and *the initiator of T* is a name.  F026.2 is what
  happens when a writer treats a noun that is not functional as if it
  were.
- **Count before searching.**  A derivation in the Lambek calculus uses
  each atom as often as a result as it does as an argument.  The first
  version checked that once all words had categories, and read the corpus
  in both modes in 92 s.  Checking it while categories are assigned, with
  the least and greatest counts the remaining words can contribute, gives
  the same output in about 1 s.
- **GF writes type errors to standard error, and only when the parse is
  not piped.**  `check.py` parses each sentence twice, once to see its
  errors and once to linearize its trees.

## How this work was done

As the top-level README's
[Contributing from your fork](../../../README.md#contributing-from-your-fork)
describes: a fork, a branch `work/domain-gf` from the parent's `main`,
iteration with local copies of GF 3.12, Lean 4.36.0, and Alloy 6.2.0, a
run of `check.py` committed as `RESULTS.md`, and a pull request from the
fork.
