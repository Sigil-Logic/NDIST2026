# F1: the transfer state machine

A description of F1 for the developers who will specify and build it.
Derived from the Digital ICD: [`06-design.md`](../../../pq-tftp/icd/06-design.md)
§F1 (D-F1-1 to D-F1-8), [`03-requirements.md`](../../../pq-tftp/icd/03-requirements.md)
§Transfer and §Options, and [`pqt_transfer.h`](../../../pq-tftp/icd/c-api/include/pqtftp/pqt_transfer.h).
Where this page and the ICD disagree, the ICD wins; report the disagreement.

## Abstract

F1 moves one file between two endpoints using TFTP: RFC 1350, as corrected by
RFC 1123 §4.2, with the option negotiation of RFC 2347 to 2349.

One **transfer machine** runs one transfer at one endpoint.  It is a pure
function: it takes an *event* (a packet, a timer expiry, or a request from its
driver) and returns a list of *actions* (send this, arm a timer, store this
block, done).  It never touches the network, the clock, or the disk itself
(PQT-REQ-901).  That is what makes every trace in the corpus mean exactly one
thing.

The protocol is **lockstep**: one side sends block *n*, waits for the
acknowledgment of block *n*, then sends block *n* + 1 (PQT-REQ-210).  Every
other rule follows from keeping that rhythm safe on a network that loses,
duplicates, reorders, and delays packets (ASSUMPTIONS.md A-10).

Around the machine sit three small helpers:

| Component | Kind | Job |
|---|---|---|
| `pqt_xfer_*` | state machine | runs the transfer (this page's main subject) |
| `pqt_tid_check` | filter | decides whether a datagram belongs to this transfer at all |
| `pqt_request_decide` | pure function | the server's verdict on an incoming request, and the options it accepts |
| `pqt_oack_check` | pure function | the device's verdict on the server's option acknowledgment (OACK) |

## Key behaviors

1. **Two roles, two directions, one machine.**  The *initiator* (the device)
   sends the request; the *responder* (the server) answers it.  Whoever sends
   DATA is the *sender*; whoever sends ACKs is the *receiver*.

   | | Read (RRQ: device pulls) | Write (WRQ: device pushes) |
   |---|---|---|
   | Initiator | receiver | sender |
   | Responder | sender | receiver |

2. **Lockstep.**  At most one packet outstanding (PQT-REQ-210).
3. **No Sorcerer's Apprentice.**  The sender never resends DATA because a
   duplicate ACK arrived; only its timer resends (PQT-REQ-206, RFC 1123
   §4.2.3.1).
4. **Re-acknowledge, don't advance.**  A receiver that sees the previous DATA
   again resends the previous ACK and stays where it is (PQT-REQ-207).
5. **A short block ends the transfer.**  DATA whose payload is shorter than
   the *agreed* blksize (not 512) is the last one; a file that is an exact
   multiple of blksize ends with an empty DATA (PQT-REQ-205).
6. **The receiver dallies.**  After acknowledging the last block it waits,
   ready to resend that ACK if the final DATA comes again (PQT-REQ-209).
7. **Block numbers never wrap.**  Needing block 65536 is an error, not a
   wrap to 0 (PQT-REQ-211).
8. **Adaptive, bounded retransmission.**  The timeout follows measured round
   trips (RFC 6298, Karn's rule), backs off on each timeout, and gives up
   after `retransmit_max` resends (PQT-REQ-208, D-F1-3).
9. **Strangers are answered, not obeyed.**  A packet from the wrong
   transfer identifier (TID) gets ERROR 5 sent back to its sender and
   changes nothing (PQT-REQ-202).
10. **Exactly one ending.**  Every transfer ends once, as `COMPLETED`,
    `ABORTED`, or `ABANDONED` (PQT-REQ-212).  Every `DONE` is immediately
    preceded by `CANCEL_TIMER`.

## Vocabulary for the diagrams

| Term | Meaning |
|---|---|
| `n` | the block number the state is about; starts at 1 |
| final(n) | DATA *n*'s payload is shorter than the agreed blksize |
| rto | the current retransmission timeout, in ms (D-F1-3) |
| ceilings | the block ceiling (no block 65536) and size ceiling (`tsize_max`) of D-F1-8 |
| abort set | the four events that end any active state; see [Leaving any active state](#leaving-any-active-state) |

## The diagrams

### Figure 1: the whole machine

Every state inside **Active** also leaves on the *abort set*; one arrow
stands for all of them, so the diagram does not need an arrow per state.

```mermaid
stateDiagram-v2
    direction LR

    state Active {
        direction LR
        state "REQ" as REQ
        state "OACK_SENT" as OACK_SENT
        state "FETCH(n)" as FETCH
        state "SENT(n)" as SENT
        state "RECV(n)" as RECV

        [*] --> REQ : initiator starts
        [*] --> OACK_SENT : responder, read, with options
        [*] --> FETCH : responder, read, no options
        [*] --> RECV : responder, write

        REQ --> FETCH : write, peer agrees
        REQ --> RECV : read, peer agrees
        OACK_SENT --> FETCH : ACK 0
        FETCH --> SENT : DATA_READY(n)
        SENT --> FETCH : ACK n, not final
    }

    state "DALLY(n)" as DALLY
    state "ENDED" as ENDED

    RECV --> DALLY : DATA n, final
    SENT --> ENDED : ACK n, final  (completed)
    DALLY --> ENDED : dally timer  (completed)
    Active --> ENDED : abort set  (aborted / abandoned)
    ENDED --> [*]
```

The top row (`OACK_SENT`, `FETCH`, `SENT`) is the **sender**; `RECV` and
`DALLY` are the **receiver**.  `REQ` is the initiator's waiting room before it
knows which TID the server answered from.

### Figure 2: the sender

```mermaid
stateDiagram-v2
    direction LR
    state "OACK_SENT" as OACK_SENT
    state "FETCH(n)" as FETCH
    state "SENT(n)" as SENT
    state "ENDED" as ENDED

    OACK_SENT --> FETCH : ACK 0 / REQUEST_DATA(1)
    FETCH --> SENT : DATA_READY(n) / SEND DATA n, SET_TIMER
    SENT --> FETCH : ACK n, not final / REQUEST_DATA(n+1)
    SENT --> SENT : ACK m, m ≠ n / nothing
    SENT --> SENT : timer, retries left / resend DATA n
    SENT --> ENDED : ACK n, final / DONE(completed)
    FETCH --> ENDED : beyond a ceiling / ERROR 3
    FETCH --> ENDED : SOURCE_ERROR(c) / ERROR c
```

### Figure 3: the receiver

```mermaid
stateDiagram-v2
    direction LR
    state "RECV(n)" as RECV
    state "DALLY(n)" as DALLY
    state "ENDED" as ENDED

    RECV --> RECV : DATA n, not final / DELIVER, ACK n, now n+1
    RECV --> RECV : DATA n−1 / resend ACK n−1
    RECV --> RECV : other DATA m / nothing
    RECV --> DALLY : DATA n, final / DELIVER, ACK n, SET_TIMER(dally)
    RECV --> ENDED : beyond a ceiling / ERROR 3
    RECV --> ENDED : SINK_ERROR(c) / ERROR c
    DALLY --> DALLY : DATA n again / resend ACK n
    DALLY --> ENDED : dally timer, ERROR, or CANCEL / DONE(completed)
    DALLY --> ENDED : SINK_ERROR(c) / ERROR c, DONE(aborted)
```

### Figure 4: the TID filter, in front of the machine

Every datagram passes this filter before the machine sees it (PQT-REQ-202).

```mermaid
flowchart LR
    D[datagram arrives] --> Q1{from the bound peer?}
    Q1 -- yes --> PEER[PEER: give it to the machine]
    Q1 -- no --> Q2{initiator in REQ, and from the server's address?}
    Q2 -- yes --> FIRST[FIRST: give it to the machine, which binds this TID]
    Q2 -- no --> FOREIGN[FOREIGN: send ERROR 5 back to that source; machine untouched]
```

In `ENDED` the filter returns `PQT_E_STATE`: no ERROR 5 is sent on behalf of a
finished transfer.

## Each transition, explained

### Starting (D-F1-1)

| Who | Actions | Enters | Why |
|---|---|---|---|
| initiator | `SEND(request)`, `SET_TIMER(rto)` | `REQ` | the request is the outstanding packet until the server answers |
| responder, read, options accepted | `SEND(OACK)`, `SET_TIMER(rto)` | `OACK_SENT` | the OACK replaces DATA 1 as the first reply; wait for ACK 0 |
| responder, read, no options | `REQUEST_DATA(1)` | `FETCH(1)` | nothing to negotiate: go get block 1 |
| responder, write, options accepted | `SEND(OACK)`, `SET_TIMER(rto)` | `RECV(1)` | the OACK stands in for ACK 0 |
| responder, write, no options | `SEND(ACK 0)`, `SET_TIMER(rto)` | `RECV(1)` | a write is acknowledged with block 0 (PQT-REQ-203) |

A responder only starts after `pqt_request_decide` says PROCEED.  An
initiator refuses to start (status `PQT_E_INVALID_ARGUMENT`, nothing
emitted) on a request outside its domain or its build (D-F1-6).

### `REQ`: the initiator's first reply

The first reply is the only time the machine learns the server's TID.  Every
row that accepts a reply begins with `BIND_PEER(source)`.  Anything else from
the server's address, malformed datagrams included, is ignored and binds
nothing.

| Receiving | Actions | Enters | Why |
|---|---|---|---|
| OACK, check accepts, read | `BIND_PEER`, `NEGOTIATED`, `SEND(ACK 0)`, `SET_TIMER` | `RECV(1)` | ACK 0 tells the server to start sending |
| OACK, check accepts, write | `BIND_PEER`, `NEGOTIATED`, `CANCEL_TIMER`, `REQUEST_DATA(1)` | `FETCH(1)` | the OACK is the go-ahead; fetch block 1 |
| OACK, check rejects | `BIND_PEER`, `SEND(ERROR 8)`, `CANCEL_TIMER`, `DONE(aborted, 8)` | `ENDED` | refuse the whole negotiation (PQT-REQ-237) |
| DATA 1 or ACK 0, `pq_required` | `BIND_PEER`, `SEND(ERROR 8)`, `CANCEL_TIMER`, `DONE(aborted, 8)` | `ENDED` | the server skipped the PQ options: a downgrade (PQT-REQ-309) |
| DATA 1 (read) | `BIND_PEER`, `NEGOTIATED(defaults)`, then as `RECV(1)` receiving DATA 1 | as `RECV(1)` | server ignored options; run on defaults |
| ACK 0 (write) | `BIND_PEER`, `NEGOTIATED(defaults)`, `CANCEL_TIMER`, `REQUEST_DATA(1)` | `FETCH(1)` | as above, for a write |
| ERROR | `BIND_PEER`, `CANCEL_TIMER`, `DONE(aborted, code)` | `ENDED` | the server refused |

`NEGOTIATED` always comes before the first `SEND` after it, so a PQ driver can
derive keys before that packet leaves (D-F4-1).  `defaults` is blksize 512,
no timeout, no tsize, no PQ.

### Sender: `OACK_SENT`, `FETCH(n)`, `SENT(n)`

| In | Receiving | Actions | Enters | Why |
|---|---|---|---|---|
| `OACK_SENT` | ACK 0 | `CANCEL_TIMER`, `REQUEST_DATA(1)` | `FETCH(1)` | client accepted the OACK |
| `FETCH(n)` | `DATA_READY(n, data)`, within ceilings | `SEND(DATA n)`, `SET_TIMER(rto)` | `SENT(n)` | the driver supplied the block; send it |
| `FETCH(n)` | `DATA_READY`, beyond a ceiling | `SEND(ERROR 3)`, `CANCEL_TIMER`, `DONE(aborted, 3)` | `ENDED` | would need block 65536 or exceed `tsize_max` (D-F1-8) |
| `FETCH(n)` | `SOURCE_ERROR(c)` | `SEND(ERROR c)`, `CANCEL_TIMER`, `DONE(aborted, c)` | `ENDED` | the file could not be read |
| `SENT(n)` | ACK *n*, not final(n) | `CANCEL_TIMER`, `REQUEST_DATA(n+1)` | `FETCH(n+1)` | block acknowledged; next one |
| `SENT(n)` | ACK *n*, final(n) | `CANCEL_TIMER`, `DONE(completed)` | `ENDED` | last block acknowledged: success |
| `SENT(n)` | ACK *m*, *m* ≠ *n* | none | `SENT(n)` | **the whole of PQT-REQ-206**: duplicate, old, or future ACKs do nothing |

`FETCH` has no timer armed: the machine is waiting on its own driver, not the
network.

### Receiver: `RECV(n)`, `DALLY(n)`

| In | Receiving | Actions | Enters | Why |
|---|---|---|---|---|
| `RECV(n)` | DATA *n*, within ceilings, not final | `DELIVER(n)`, `SEND(ACK n)`, `SET_TIMER(rto)` | `RECV(n+1)` | store, acknowledge, wait for the next |
| `RECV(n)` | DATA *n*, within ceilings, final | `DELIVER(n)`, `SEND(ACK n)`, `SET_TIMER(dally_ms)` | `DALLY(n)` | last block; start dallying |
| `RECV(n)` | DATA *n*, beyond a ceiling | `SEND(ERROR 3)`, `CANCEL_TIMER`, `DONE(aborted, 3)` | `ENDED` | the receiver enforces its own limit, not the peer's tsize (PQT-REQ-234) |
| `RECV(n)`, *n* ≥ 2 | DATA *n* − 1 | `SEND(ACK n−1)` | `RECV(n)` | our ACK was probably lost; resend it, timer unchanged (PQT-REQ-207) |
| `RECV(n)` | any other DATA *m* | none | `RECV(n)` | stale or bogus (e.g. DATA 0) |
| `RECV(n)` | `SINK_ERROR(c)` | `SEND(ERROR c)`, `CANCEL_TIMER`, `DONE(aborted, c)` | `ENDED` | storage failed |
| `DALLY(n)` | DATA *n* | `SEND(ACK n)` | `DALLY(n)` | the final ACK was lost; resend it |
| `DALLY(n)` | the dally timer | `CANCEL_TIMER`, `DONE(completed)` | `ENDED` | quiet long enough: done |
| `DALLY(n)` | ERROR | `CANCEL_TIMER`, `DONE(completed, code)` | `ENDED` | the transfer already succeeded |
| `DALLY(n)` | `CANCEL(c)` | `CANCEL_TIMER`, `DONE(completed, c)` | `ENDED` | sends nothing: no ERROR owed for a success |
| `DALLY(n)` | `SINK_ERROR(c)` | `SEND(ERROR c)`, `CANCEL_TIMER`, `DONE(aborted, c)` | `ENDED` | storing the final block failed, so it never really completed |
| `DALLY(n)` | anything else, malformed included | none | `DALLY(n)` | |

### Leaving any active state

These apply in every state except `DALLY` and `ENDED` (the *abort set* in
Figure 1, plus the timer).

| Receiving | Actions | Enters | Why |
|---|---|---|---|
| ERROR from the peer | `CANCEL_TIMER`, `DONE(aborted, code)` | `ENDED` | an ERROR is never acknowledged or retransmitted (PQT-REQ-204) |
| malformed datagram from the bound peer | `SEND(ERROR 4)`, `CANCEL_TIMER`, `DONE(aborted, 4)` | `ENDED` | illegal TFTP operation |
| `CANCEL(c)`, peer bound | `SEND(ERROR c)`, `CANCEL_TIMER`, `DONE(aborted, c)` | `ENDED` | the application stopped |
| `CANCEL(c)`, in `REQ` | `CANCEL_TIMER`, `DONE(aborted, c)` | `ENDED` | no peer to tell |
| timer, retries left | `SEND(last packet)`, `SET_TIMER(rto)` after backoff | unchanged | the outstanding packet was lost |
| timer, retries exhausted, peer bound | `SEND(ERROR 0)`, `CANCEL_TIMER`, `DONE(abandoned, 0)` | `ENDED` | give up (PQT-REQ-208) |
| timer, retries exhausted, in `REQ` | `CANCEL_TIMER`, `DONE(abandoned, 0)` | `ENDED` | give up; no peer to tell |

A well-formed packet that no row names (a request, an OACK after
negotiation, an ACK at a receiver, a DATA at a sender) is **ignored**: no
action, no timer change (D-F1-2).

### `ENDED`

Every call returns `PQT_E_STATE`, timer events and the TID check included.

### Precondition failures (D-F1-2)

These are driver bugs, not network events.  The step returns `PQT_E_STATE`,
emits nothing, and changes nothing:

- `DATA_READY` outside `FETCH(n)`, or for a block other than *n*;
- `SOURCE_ERROR` outside `FETCH`;
- `SINK_ERROR` outside `RECV` and `DALLY`.

`DATA_READY` larger than the agreed blksize, or an error code above 8, returns
`PQT_E_INVALID_ARGUMENT`.  The state is checked first.

## Timers (D-F1-3)

One timer.  Each `SET_TIMER` carries a generation number, one more than the
last, starting at 1.  A `TIMER` event acts only if a timer is armed and its
generation is the latest; any other is ignored with `PQT_OK`.

| Moment | rto becomes |
|---|---|
| start | `rto_initial_ms` |
| a `timeout` option agreed | `clamp(timeout_s × 1000, rto_min_ms, rto_max_ms)` |
| first round-trip sample *R* | `srtt = R`, `rttvar = R div 2` |
| later samples | `rttvar = (3·rttvar + abs(srtt − R)) div 4`, then `srtt = (7·srtt + R) div 8` |
| after any sample | `clamp(srtt + max(1, 4·rttvar), rto_min_ms, rto_max_ms)` |
| timeout, retries left | `min(2·rto, rto_max_ms)`, then resend |

A sample is taken only when the answered packet was sent exactly once
(Karn's rule).  Resending an ACK because DATA came again is an answer, not a
retransmission: it neither counts nor spoils the sample.  The dally timer is
fixed at `dally_ms`.

All arithmetic is in at least 64 bits and clamped before storing.  Time
values wrap modulo 2³² (A-06).

## The two decision functions

### `pqt_request_decide`: the server's verdict (D-F1-4)

The checks run in this order; the first failure decides the ERROR.  The order
is a security property: check 4 precedes 5 and 6 so that a requester without
a session cannot learn which protected names exist (PQT-REQ-310).

```mermaid
flowchart TD
    C1{1. RRQ or WRQ?} -- no --> X1[E_INVALID_ARGUMENT]
    C1 -- yes --> C2{2. WRQ needs the Write feature}
    C2 -- fails --> R4a[REFUSE 4]
    C2 -- ok --> C3{3. mode is octet, any case}
    C3 -- fails --> R4b[REFUSE 4]
    C3 -- ok --> C4{4. protected: PQ build, pqsid and pqnonce well formed, live session}
    C4 -- fails --> R2a[REFUSE 2]
    C4 -- ok --> C5{5. name inside the served root}
    C5 -- fails --> R2b[REFUSE 2]
    C5 -- ok --> C6{6. RRQ: file exists. WRQ: it does not}
    C6 -- fails --> R16[REFUSE 1 for RRQ, 6 for WRQ]
    C6 -- ok --> NEG[negotiate options, D-F1-7]
    NEG --> C7{7. WRQ tsize within PQT-PAR-03 and space}
    C7 -- fails --> R3a[REFUSE 3]
    C7 -- ok --> C8{8. RRQ file size within min of PQT-PAR-03 and 65535 × blksize − 1}
    C8 -- fails --> R3b[REFUSE 3]
    C8 -- ok --> P[PROCEED]
```

### `pqt_oack_check`: the device's verdict (D-F1-6)

The device rejects the server's OACK (and sends ERROR 8) if any of these
hold:

- the request itself was outside the initiator's domain;
- the OACK names an option the request did not;
- `blksize` is not a decimal, is below 8, or is above what was requested;
- `timeout` differs, octet for octet, from what was requested;
- `tsize` is not a decimal; on a read it exceeds `tsize_max` or `65535 × blksize − 1`; on a write it differs from what was requested;
- `pqsid` or `pqnonce` comes back changed, or only one of them comes back;
- `pq_required` is set and the OACK does not name both.

Otherwise it accepts: each named option takes the OACK's value, and every
other option takes its default.

## Where to go next

- The 78 traces `pqt-tr-f1-*.json` in [`traces/corpus/`](../../../pq-tftp/traces/corpus/)
  are the test of any specification or implementation built from this page.
  Read one accept trace (F1-001, a two-block read) alongside Figure 3 first.
- The 12 reject traces are the classic mistakes this design rules out.  Among the
  six for the machine itself: resending on a duplicate ACK (F1-003), wrapping the block counter (F1-005),
  detecting the final block against 512 (F1-008), skipping the dally (F1-025).
