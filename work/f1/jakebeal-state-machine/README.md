# F1: the transfer state machine

A description of F1 for the developers who will specify and build it.  It is
derived from the Digital ICD:

- [`06-design.md`](../../../pq-tftp/icd/06-design.md), section "F1: Transfer" (decisions D-F1-1 to D-F1-8);
- [`03-requirements.md`](../../../pq-tftp/icd/03-requirements.md), sections "Transfer (F1)" and "Options (F1)" (requirements PQT-REQ-2nn);
- [`pqt_transfer.h`](../../../pq-tftp/icd/c-api/include/pqtftp/pqt_transfer.h), the C interface;
- [`ASSUMPTIONS.md`](../../../pq-tftp/ASSUMPTIONS.md), for assumptions A-nn.

Where this page and the ICD disagree, the ICD wins; report the disagreement.

## Abstract

F1 moves one file between two endpoints using TFTP:
[RFC 1350](https://www.rfc-editor.org/rfc/rfc1350), as corrected by
[RFC 1123 §4.2](https://www.rfc-editor.org/rfc/rfc1123#section-4.2), with the
option negotiation of [RFC 2347](https://www.rfc-editor.org/rfc/rfc2347),
[RFC 2348](https://www.rfc-editor.org/rfc/rfc2348), and
[RFC 2349](https://www.rfc-editor.org/rfc/rfc2349).  Pinned copies of all
five are in [`pq-tftp/standards/rfc/`](../../../pq-tftp/standards/rfc/).

One **transfer machine** runs one transfer at one endpoint.  It is a pure
function: it takes an *event* (a packet, a timer expiry, or a request from its
driver) and returns a list of *actions* (send this, arm a timer, store this
block, done).  It never touches the network, the clock, or the disk itself
(PQT-REQ-901).  That is what makes every trace in the corpus mean exactly one
thing.

The protocol is **lockstep**: one side sends block *n*, waits for the
acknowledgment of block *n*, then sends block *n* + 1 (PQT-REQ-210).  Every
other rule follows from keeping that rhythm safe on a network that loses,
duplicates, reorders, and delays packets (assumption A-10).

Around the machine sit three small helpers:

| Component | Kind | Job |
|---|---|---|
| Transfer machine | State machine | Runs the transfer (this page's main subject) |
| TID check | Filter | Decides whether a datagram belongs to this transfer at all |
| Request decision | Pure function | The server's verdict on an incoming request, and the options it accepts |
| OACK check | Pure function | The device's verdict on the server's option acknowledgment (OACK) |

## Key behaviors

1. **Two roles, two directions, one machine.**  The *initiator* (the device)
   sends the request; the *responder* (the server) answers it.  Whoever sends
   Data is the *sender*; whoever sends ACKs is the *receiver*.

   | | Read (RRQ: device pulls) | Write (WRQ: device pushes) |
   |---|---|---|
   | Initiator | Receiver | Sender |
   | Responder | Sender | Receiver |

2. **Lockstep.**  At most one packet outstanding (PQT-REQ-210).
3. **No Sorcerer's Apprentice.**  The sender never resends Data because a
   duplicate ACK arrived; only its timer resends (PQT-REQ-206,
   [RFC 1123 §4.2.3.1](https://www.rfc-editor.org/rfc/rfc1123#section-4.2.3.1)).
4. **Re-acknowledge, don't advance.**  A receiver that sees the previous Data
   again resends the previous ACK and stays where it is (PQT-REQ-207).
5. **A short block ends the transfer.**  Data whose payload is shorter than
   the *agreed* block size (not 512) is the last one; a file that is an exact
   multiple of the block size ends with an empty Data (PQT-REQ-205).
6. **The receiver dallies.**  After acknowledging the last block it waits,
   ready to resend that ACK if the final Data comes again (PQT-REQ-209).
7. **Block numbers never wrap.**  Needing block 65536 is an error, not a
   wrap to 0 (PQT-REQ-211).
8. **Adaptive, bounded retransmission.**  The timeout follows measured round
   trips ([RFC 6298](https://www.rfc-editor.org/rfc/rfc6298), with Karn's
   rule), backs off on each timeout, and gives up after the configured number
   of resends (PQT-REQ-208, D-F1-3).
9. **Strangers are answered, not obeyed.**  A packet from the wrong
   transfer identifier (TID) gets Error 5 sent back to its sender and
   changes nothing (PQT-REQ-202).
10. **Exactly one ending.**  Every transfer ends once, as completed,
    aborted, or abandoned (PQT-REQ-212).  Every "done" action is immediately
    preceded by "cancel timer".

## Vocabulary

| Term | Meaning |
|---|---|
| *n* | The block number the state is about; starts at 1 |
| Final(*n*) | Data *n*'s payload is shorter than the agreed block size |
| RTO | The current retransmission timeout, in ms (D-F1-3) |
| Ceilings | The block ceiling (no block 65536) and the size ceiling (the configured maximum transfer size) of D-F1-8 |
| Abort set | The events that end any active state; see [Leaving any active state](#leaving-any-active-state) |

### Names on this page and in the C header

| This page | [`pqt_transfer.h`](../../../pq-tftp/icd/c-api/include/pqtftp/pqt_transfer.h) and the ICD |
|---|---|
| States: Requesting, OACK sent, Fetching(*n*), Sent(*n*), Receiving(*n*), Dallying(*n*), Ended | `REQ`, `OACK_SENT`, `FETCH(n)`, `SENT(n)`, `RECV(n)`, `DALLY(n)`, `ENDED` |
| Actions: send, set timer, cancel timer, bind peer, negotiated, request data, deliver, done | `PQT_XACT_SEND`, `_SET_TIMER`, `_CANCEL_TIMER`, `_BIND_PEER`, `_NEGOTIATED`, `_REQUEST_DATA`, `_DELIVER`, `_DONE` |
| Events: packet, malformed, timer, data ready, source error, sink error, cancel | `PQT_XEV_PACKET`, `_MALFORMED`, `_TIMER`, `_DATA_READY`, `_SOURCE_ERROR`, `_SINK_ERROR`, `_CANCEL` |
| Outcomes: completed, aborted, abandoned | `PQT_OUTCOME_COMPLETED`, `_ABORTED`, `_ABANDONED` |
| Packets: RRQ, WRQ, Data, ACK, Error, OACK | opcodes 1 to 6 |
| State error, invalid argument | `PQT_E_STATE`, `PQT_E_INVALID_ARGUMENT` |

## The diagrams

### Figure 1: two machines, talking

A transfer always has two endpoints, and **each runs its own copy of the
machine**.  The two copies share nothing but the packets between them;
neither can see the other's state.  Here the device reads a two-block file
from the server, with no options.  In a read, the device is the receiver and
the server the sender.  Time runs downward.

```mermaid
sequenceDiagram
    participant D as Device (initiator, receiver)
    participant S as Server (responder, sender)

    Note over D: Requesting
    D->>S: RRQ "firmware.bin", to port 69
    Note over S: Fetching(1), then Sent(1)
    S->>D: Data 1 (a full block), from a new port: the server's TID
    Note over D: Binds the server's TID<br/>Receiving(2)
    D->>S: ACK 1
    Note over S: Fetching(2), then Sent(2)
    S->>D: Data 2 (a short block, so the last)
    Note over D: Dallying(2)
    D->>S: ACK 2
    Note over S: Ended (completed)
    Note over D: Dally timer expires<br/>Ended (completed)
```

Three things to notice:

- **Lockstep.**  Every Data waits for the ACK before it, and every ACK
  answers exactly one Data.
- **Each side finishes on its own.**  The server is done when ACK 2 arrives.
  The device cannot know that ACK 2 arrived, so it waits (dallies), ready to
  resend ACK 2 if Data 2 shows up again.
- **The server answers from a new port.**  The request goes to port 69, but
  the server replies from a fresh port, its transfer identifier (TID).  From
  then on, the device accepts packets only from that TID.

### How each side knows it is done

There is no "goodbye" packet.  The signal is a **short block**: a Data whose
payload is shorter than the agreed block size is the last one (PQT-REQ-205,
[RFC 1350 §6](https://www.rfc-editor.org/rfc/rfc1350#section-6)).  Both sides
can see it, because both know the agreed block size.

- **The sender** knows the block it just sent was short.  When the ACK for
  that block arrives, it is done: **completed**.
- **The receiver** knows the Data it just received was short.  It stores the
  block, sends the ACK, and then **dallies**: it waits a fixed time, ready to
  resend that ACK.  When the dally timer expires, it is done: **completed**.

Two details that are easy to get wrong:

- "Short" means shorter than the **agreed** block size, which may not be 512,
  and it is measured on the payload alone, not the datagram.
- If the file is an exact multiple of the block size, the last full block is
  not short, so the sender follows it with an **empty** Data block (payload
  of 0 octets) to mark the end.

### Figure 2: why the receiver dallies

The receiver cannot know whether its last ACK arrived.  If it ended right
away and that ACK were lost, the sender would resend the last Data to nobody.
Dallying covers that case.

```mermaid
sequenceDiagram
    participant D as Device (receiver)
    participant S as Server (sender)

    Note over S: Sent(2)
    S->>D: Data 2 (short, so the last)
    Note over D: Dallying(2)
    D-xS: ACK 2 (lost in the network)
    Note over S: Timer expires: still Sent(2)
    S->>D: Data 2 again
    Note over D: Still Dallying(2): resend ACK 2
    D->>S: ACK 2
    Note over S: Ended (completed)
    Note over D: Dally timer expires<br/>Ended (completed)
```

### When the two sides disagree

Dallying makes a mismatch rarer; it cannot remove it.  If every copy of the
final ACK is lost until the receiver's dally ends, then:

- the **receiver** ends **completed**: it holds every block and acknowledged
  the last;
- the **sender** keeps retransmitting the last Data, runs out of retries, and
  ends **abandoned**.  It also sends Error 0, which nobody is listening for.

Both are right from what each can see.  This is true of any protocol whose
last message cannot itself be acknowledged; RFC 1350 §6 says that a sender
that times out on the last block knows only that "the transfer may still
have been completed successfully".  So the design never promises that the
two sides agree, and no specification should state that they do
(PQT-REQ-212, criterion PQT-SC-212.3).

### The three outcomes

Every transfer ends exactly once at each endpoint, with one of these
(PQT-REQ-212):

| Outcome | Meaning | How it happens |
|---|---|---|
| Completed | The file got through, as far as this side can tell | Sender: the ACK of the short block arrives.  Receiver: the dally ends, or an Error or a cancel arrives during the dally |
| Aborted | Something stopped the transfer | An Error is received or sent: a malformed packet, a refused OACK, a ceiling exceeded, a storage or read failure, or a cancel by the application |
| Abandoned | This side gave up waiting | Retransmissions ran out with no answer |

The rest of this page describes one copy of the machine at a time.

### Figure 3: the whole machine

Every state inside **Active** also leaves on the abort set; one arrow stands
for all of them, so the diagram does not need an arrow per state.

```mermaid
stateDiagram-v2
    direction LR

    state Active {
        direction LR
        state "Requesting" as REQ
        state "OACK sent" as OACK_SENT
        state "Fetching(n)" as FETCH
        state "Sent(n)" as SENT
        state "Receiving(n)" as RECV

        [*] --> REQ : initiator starts
        [*] --> OACK_SENT : responder, read, with options
        [*] --> FETCH : responder, read, no options
        [*] --> RECV : responder, write

        REQ --> FETCH : write, peer agrees
        REQ --> RECV : read, peer agrees
        OACK_SENT --> FETCH : ACK 0
        FETCH --> SENT : data ready(n)
        SENT --> FETCH : ACK n, not final
    }

    state "Dallying(n)" as DALLY
    state "Ended" as ENDED

    RECV --> DALLY : Data n, final
    SENT --> ENDED : ACK n, final (completed)
    DALLY --> ENDED : dally timer (completed)
    Active --> ENDED : abort set (aborted or abandoned)
    ENDED --> [*]
```

The top row (OACK sent, Fetching, Sent) is the **sender**; Receiving and
Dallying are the **receiver**.  Requesting is the initiator's waiting room
before it knows which TID the server answered from.

### Figure 4: the sender

```mermaid
stateDiagram-v2
    direction LR
    state "OACK sent" as OACK_SENT
    state "Fetching(n)" as FETCH
    state "Sent(n)" as SENT
    state "Ended" as ENDED

    OACK_SENT --> FETCH : ACK 0 / request data(1)
    FETCH --> SENT : data ready(n) / send Data n, set timer
    SENT --> FETCH : ACK n, not final / request data(n+1)
    SENT --> SENT : ACK m, m ≠ n / nothing
    SENT --> SENT : timer, retries left / resend Data n
    SENT --> ENDED : ACK n, final / done(completed)
    FETCH --> ENDED : beyond a ceiling / Error 3
    FETCH --> ENDED : source error(c) / Error c
```

### Figure 5: the receiver

```mermaid
stateDiagram-v2
    direction LR
    state "Receiving(n)" as RECV
    state "Dallying(n)" as DALLY
    state "Ended" as ENDED

    RECV --> RECV : Data n, not final / deliver, ACK n, now n+1
    RECV --> RECV : Data n−1 / resend ACK n−1
    RECV --> RECV : other Data m / nothing
    RECV --> DALLY : Data n, final / deliver, ACK n, set dally timer
    RECV --> ENDED : beyond a ceiling / Error 3
    RECV --> ENDED : sink error(c) / Error c
    DALLY --> DALLY : Data n again / resend ACK n
    DALLY --> ENDED : dally timer, Error, or cancel / done(completed)
    DALLY --> ENDED : sink error(c) / Error c, done(aborted)
```

### Figure 6: the TID check, in front of the machine

Every datagram passes this check before the machine sees it (PQT-REQ-202).

```mermaid
flowchart LR
    D[Datagram arrives] --> Q1{From the bound peer?}
    Q1 -- yes --> PEER[Peer: give it to the machine]
    Q1 -- no --> Q2{Initiator in Requesting, and from the server's address?}
    Q2 -- yes --> FIRST[First: give it to the machine, which binds this TID]
    Q2 -- no --> FOREIGN[Foreign: send Error 5 back to that source; machine untouched]
```

In Ended the check returns a state error: no Error 5 is sent on behalf of a
finished transfer.

## Each transition, explained

### Starting (D-F1-1)

| Who | Actions | Enters | Why |
|---|---|---|---|
| Initiator | Send request, set timer | Requesting | The request is the outstanding packet until the server answers |
| Responder, read, options accepted | Send OACK, set timer | OACK sent | The OACK replaces Data 1 as the first reply; wait for ACK 0 |
| Responder, read, no options | Request data(1) | Fetching(1) | Nothing to negotiate: go get block 1 |
| Responder, write, options accepted | Send OACK, set timer | Receiving(1) | The OACK stands in for ACK 0 |
| Responder, write, no options | Send ACK 0, set timer | Receiving(1) | A write is acknowledged with block 0 (PQT-REQ-203) |

A responder starts only after the request decision says "proceed".  An
initiator refuses to start (invalid argument, nothing emitted) on a request
outside its domain or its build (D-F1-6).

### Requesting: the initiator's first reply

The first reply is the only time the machine learns the server's TID.  Every
row that accepts a reply begins with "bind peer".  Anything else from the
server's address, malformed datagrams included, is ignored and binds nothing.

| Receiving | Actions | Enters | Why |
|---|---|---|---|
| OACK, check accepts, read | Bind peer, negotiated, send ACK 0, set timer | Receiving(1) | ACK 0 tells the server to start sending |
| OACK, check accepts, write | Bind peer, negotiated, cancel timer, request data(1) | Fetching(1) | The OACK is the go-ahead; fetch block 1 |
| OACK, check rejects | Bind peer, send Error 8, cancel timer, done(aborted, 8) | Ended | Refuse the whole negotiation (PQT-REQ-237) |
| Data 1 or ACK 0, PQ required | Bind peer, send Error 8, cancel timer, done(aborted, 8) | Ended | The server skipped the PQ options: a downgrade (PQT-REQ-309) |
| Data 1 (read) | Bind peer, negotiated(defaults), then as Receiving(1) receiving Data 1 | As Receiving(1) | The server ignored the options; run on defaults |
| ACK 0 (write) | Bind peer, negotiated(defaults), cancel timer, request data(1) | Fetching(1) | As above, for a write |
| Error | Bind peer, cancel timer, done(aborted, code) | Ended | The server refused |

"Negotiated" always comes before the first "send" after it, so a PQ driver
can derive keys before that packet leaves (D-F4-1).  The defaults are block
size 512, no timeout, no transfer size, no PQ.

### Sender: OACK sent, Fetching(*n*), Sent(*n*)

| In | Receiving | Actions | Enters | Why |
|---|---|---|---|---|
| OACK sent | ACK 0 | Cancel timer, request data(1) | Fetching(1) | The client accepted the OACK |
| Fetching(*n*) | Data ready(*n*), within ceilings | Send Data *n*, set timer | Sent(*n*) | The driver supplied the block; send it |
| Fetching(*n*) | Data ready, beyond a ceiling | Send Error 3, cancel timer, done(aborted, 3) | Ended | It would need block 65536 or exceed the size ceiling (D-F1-8) |
| Fetching(*n*) | Source error(*c*) | Send Error *c*, cancel timer, done(aborted, *c*) | Ended | The file could not be read |
| Sent(*n*) | ACK *n*, not final(*n*) | Cancel timer, request data(*n*+1) | Fetching(*n*+1) | Block acknowledged; next one |
| Sent(*n*) | ACK *n*, final(*n*) | Cancel timer, done(completed) | Ended | Last block acknowledged: success |
| Sent(*n*) | ACK *m*, *m* ≠ *n* | None | Sent(*n*) | **The whole of PQT-REQ-206**: duplicate, old, or future ACKs do nothing |

Fetching has no timer armed: the machine is waiting on its own driver, not
the network.

### Receiver: Receiving(*n*), Dallying(*n*)

| In | Receiving | Actions | Enters | Why |
|---|---|---|---|---|
| Receiving(*n*) | Data *n*, within ceilings, not final | Deliver(*n*), send ACK *n*, set timer | Receiving(*n*+1) | Store, acknowledge, wait for the next |
| Receiving(*n*) | Data *n*, within ceilings, final | Deliver(*n*), send ACK *n*, set dally timer | Dallying(*n*) | Last block; start dallying |
| Receiving(*n*) | Data *n*, beyond a ceiling | Send Error 3, cancel timer, done(aborted, 3) | Ended | The receiver enforces its own limit, not the peer's stated size (PQT-REQ-234) |
| Receiving(*n*), *n* ≥ 2 | Data *n* − 1 | Send ACK *n* − 1 | Receiving(*n*) | Our ACK was probably lost; resend it, timer unchanged (PQT-REQ-207) |
| Receiving(*n*) | Any other Data *m* | None | Receiving(*n*) | Stale or bogus (for example, Data 0) |
| Receiving(*n*) | Sink error(*c*) | Send Error *c*, cancel timer, done(aborted, *c*) | Ended | Storage failed |
| Dallying(*n*) | Data *n* | Send ACK *n* | Dallying(*n*) | The final ACK was lost; resend it |
| Dallying(*n*) | The dally timer | Cancel timer, done(completed) | Ended | Quiet long enough: done |
| Dallying(*n*) | Error | Cancel timer, done(completed, code) | Ended | The transfer already succeeded |
| Dallying(*n*) | Cancel(*c*) | Cancel timer, done(completed, *c*) | Ended | Sends nothing: no Error is owed for a success |
| Dallying(*n*) | Sink error(*c*) | Send Error *c*, cancel timer, done(aborted, *c*) | Ended | Storing the final block failed, so it never really completed |
| Dallying(*n*) | Anything else, malformed included | None | Dallying(*n*) | |

### Leaving any active state

These apply in every state except Dallying and Ended (the abort set in
Figure 3, plus the retransmission timer).

| Receiving | Actions | Enters | Why |
|---|---|---|---|
| Error from the peer | Cancel timer, done(aborted, code) | Ended | An Error is never acknowledged or retransmitted (PQT-REQ-204) |
| Malformed datagram from the bound peer | Send Error 4, cancel timer, done(aborted, 4) | Ended | Illegal TFTP operation |
| Cancel(*c*), peer bound | Send Error *c*, cancel timer, done(aborted, *c*) | Ended | The application stopped |
| Cancel(*c*), in Requesting | Cancel timer, done(aborted, *c*) | Ended | No peer to tell |
| Timer, retries left | Resend the last packet, set timer after backoff | Unchanged | The outstanding packet was lost |
| Timer, retries exhausted, peer bound | Send Error 0, cancel timer, done(abandoned, 0) | Ended | Give up (PQT-REQ-208) |
| Timer, retries exhausted, in Requesting | Cancel timer, done(abandoned, 0) | Ended | Give up; no peer to tell |

A well-formed packet that no row names (a request, an OACK after
negotiation, an ACK at a receiver, a Data at a sender) is **ignored**: no
action, no timer change (D-F1-2).

### Ended

Every call returns a state error, timer events and the TID check included.

### Precondition failures (D-F1-2)

These are driver bugs, not network events.  The step returns a state error,
emits nothing, and changes nothing:

- data ready outside Fetching(*n*), or for a block other than *n*;
- source error outside Fetching;
- sink error outside Receiving and Dallying.

Data ready carrying more than the agreed block size, or an error code above
8, returns invalid argument.  The state is checked first.

## Timers (D-F1-3)

There is one timer.  Each "set timer" carries a generation number, one more
than the last, starting at 1.  A timer event acts only if a timer is armed
and its generation is the latest; any other is ignored, and the step still
succeeds.

| Moment | RTO becomes |
|---|---|
| Start | The configured initial RTO |
| A timeout option is agreed | clamp(timeout × 1000, minimum RTO, maximum RTO) |
| First round-trip sample *R* | srtt = *R*, rttvar = *R* div 2 |
| Later samples | rttvar = (3·rttvar + abs(srtt − *R*)) div 4, then srtt = (7·srtt + *R*) div 8 |
| After any sample | clamp(srtt + max(1, 4·rttvar), minimum RTO, maximum RTO) |
| Timeout, retries left | min(2·RTO, maximum RTO), then resend |

These follow [RFC 6298 §2](https://www.rfc-editor.org/rfc/rfc6298#section-2)
in integer arithmetic.  A sample is taken only when the answered packet was
sent exactly once (Karn's rule,
[RFC 6298 §3](https://www.rfc-editor.org/rfc/rfc6298#section-3)).  Resending
an ACK because Data came again is an answer, not a retransmission: it neither
counts nor spoils the sample.  The dally timer is fixed at the configured
dally time.

All arithmetic is in at least 64 bits and clamped before storing.  Time
values wrap modulo 2³² (assumption A-06).

## The two decision functions

### Request decision: the server's verdict (D-F1-4)

The checks run in this order; the first failure decides the Error.  The
order is a security property: check 4 precedes checks 5 and 6, so that a
requester without a session cannot learn which protected names exist
(PQT-REQ-310).

```mermaid
flowchart TD
    C1{1. RRQ or WRQ?} -- no --> X1[Invalid argument]
    C1 -- yes --> C2{2. A WRQ needs the write feature}
    C2 -- fails --> R4a[Refuse, Error 4]
    C2 -- ok --> C3{3. Mode is octet, in any case}
    C3 -- fails --> R4b[Refuse, Error 4]
    C3 -- ok --> C4{4. If protected: PQ build, well-formed pqsid and pqnonce, live session}
    C4 -- fails --> R2a[Refuse, Error 2]
    C4 -- ok --> C5{5. Name inside the served root}
    C5 -- fails --> R2b[Refuse, Error 2]
    C5 -- ok --> C6{6. RRQ: the file exists. WRQ: it does not}
    C6 -- fails --> R16[Refuse, Error 1 for RRQ or 6 for WRQ]
    C6 -- ok --> NEG[Negotiate options, D-F1-7]
    NEG --> C7{7. WRQ transfer size within the build maximum and the space available}
    C7 -- fails --> R3a[Refuse, Error 3]
    C7 -- ok --> C8{8. RRQ file size within the build maximum and 65535 × block size − 1}
    C8 -- fails --> R3b[Refuse, Error 3]
    C8 -- ok --> P[Proceed]
```

### OACK check: the device's verdict (D-F1-6)

The device rejects the server's OACK, and sends Error 8, if any of these
holds:

- the request itself was outside the initiator's domain;
- the OACK names an option the request did not;
- the block size is not a decimal, is below 8, or is above what was requested;
- the timeout differs, octet for octet, from what was requested;
- the transfer size is not a decimal; on a read, it exceeds the configured maximum or 65535 × block size − 1; on a write, it differs from what was requested;
- the PQ session ID or nonce comes back changed, or only one of them comes back;
- PQ is required and the OACK does not name both.

Otherwise it accepts: each named option takes the OACK's value, and every
other option takes its default.

## Where to go next

- The 78 traces `pqt-tr-f1-*.json` in [`traces/corpus/`](../../../pq-tftp/traces/corpus/)
  are the test of any specification or implementation built from this page;
  [`traces/README.md`](../../../pq-tftp/traces/README.md) explains how to read
  them.  Read one accept trace (F1-001, a two-block read) alongside Figures 1
  and 5 first.
- The 12 reject traces are the classic mistakes this design rules out.  Among
  the six for the machine itself: resending on a duplicate ACK (F1-003),
  wrapping the block counter (F1-005), detecting the final block against 512
  (F1-008), and skipping the dally (F1-025).
