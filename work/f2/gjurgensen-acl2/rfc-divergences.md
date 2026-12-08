# Where the F2 codec departs from the RFCs

This note compares the codec that the ICD specifies, and that this model
follows, with the RFCs the ICD cites: RFC 1350, RFC 1123 §§1.2.2 and 4.2,
RFC 2347, RFC 2348, and RFC 2349.  For each departure it says where, if
anywhere, the ICD records it.  The verified errata of these RFCs do not bear
on the codec: RFC 1350's correct the end-of-transfer length, which is F1's
concern, and RFC 2347's corrects an example.

The theorems cited below are in `rfc-divergences.lisp`.

The question is the one the workshop asks: would someone checking a
deployment against its conformance claim find the departure?  Every profile
in `04-product-line.md` claims to implement RFC 1350, RFC 2347 and RFC 2348,
and lists its deliberate restrictions.  None of those restrictions is about
the codec.

## Departures the ICD does not state against the RFC

**1. The option count bound.**  RFC 2347 says "Any number of options may be
specified", and that options a server does not support "should not cause
an ERROR packet to be generated".  The ICD refuses, with ERROR 4, any
request with more than 16 option pairs (PQT-REQ-109, PQT-PAR-05), whatever
the options are.  A 512-octet request has room for well over 100 pairs, so
the bound is reachable by a conforming client.

The reason the ICD gives is sound: ignoring the excess would be fail-open,
since the option ignored could be `pqsid`.  But PQT-PAR-05 gives the RFC
range as "None stated", which misses RFC 2347's sentence, and no
conformance claim lists the bound as a restriction.  In the model,
`decode-refuses-request-with-more-than-16-options` proves that no limits
the codec allows decode a well-formed request with more than 16 options.
`request-with-17-options-is-well-formed` gives one such request, of 114
octets.

**2. Extra octets in an ACK or an ERROR.**  RFC 1350 gives the ACK and
ERROR formats but does not say what a receiver does with octets beyond
them.  RFC 1123 §1.2.2 says "Be liberal in what you accept".  The ICD
refuses an ACK longer than 4 octets (`BAD_LENGTH`) and an ERROR with
octets after its message's terminating zero (`TRAILING_BYTES`).  So an ACK
padded by a peer's network stack is dropped as malformed.

That is a defensible choice: the same section of RFC 1123 tells
implementations to assume the network is hostile.  But it is stated only in
D-F2-3's table.  Traces PQT-TR-F2-005 and PQT-TR-F2-006 exercise it, yet
the criteria those traces witness are about other things.  No requirement,
success criterion or conformance claim names it.  In the model,
`decode-of-ack-with-extra-octets` and `decode-of-error-with-extra-octets`
prove that a well-formed ACK or ERROR followed by any octets fails to
decode.

## Departures the ICD states

**3. Each malformed request is a typed failure.**  An empty filename, an
empty option name, a duplicate option name, or an odd number of option
strings fails to decode (PQT-REQ-102, PQT-REQ-109).  RFC 1350 and RFC 2347
say what a request contains, but not how a receiver treats one that breaks
the rules.  PQT-REQ-102 says "the enumeration is this design's".  RFC 2347
itself expects some servers to "consider extraneous data in the request
packet to be erroneous".  A duplicate name breaks RFC 2347's "an option may
only be specified once", so refusing it enforces the RFC rather than
departing from it.

**4. `netascii` and `mail` are refused.**  RFC 1123 §4.2.4 makes `netascii`
a MUST.  Every conformance claim states the refusal.  This is F1's
decision; the codec decodes any mode (PQT-REQ-108).

**5. The PQ opcodes.**  KEMINIT, KEMREPLY, ADATA and AACK are this design's
(D-F2-2).  A build without the PQ feature decodes them as unknown opcodes,
as RFC 1350 would.

## Where the codec follows the RFCs

- A request is at most 512 octets (RFC 2347).
- Option names compare without regard to case, so `blksize` and `BLKSIZE`
  are one option (RFC 2347).
- A DATA payload is at most the agreed block size (RFC 1350, RFC 2348).
- An OACK names at least one option, as RFC 2347's figure shows.
- OACK is recognized in every build, because RFC 2347 changes the base wire
  format (PQT-REQ-101).
- The decoder accepts any 16-bit ERROR code, and the encoder sends only
  codes 0 to 8: liberal in what it accepts, conservative in what it sends.
  But see the README's finding: this breaks PQT-REQ-107's second round
  trip.

## Liberal acceptance the ICD does not mention

These refuse nothing, so they cannot hurt interoperability.  They matter to
the code that consumes the decoded packet:

- RFC 1350 says the filename, the mode and an ERROR message are netascii.
  The codec accepts any octets but zero, so F1 cannot assume netascii, in a
  path for example.
- RFC 2347 says option values are case-insensitive.  The codec keeps them as
  sent, so comparing them is F1's job.
- An empty mode and an empty option value decode (D-F2-3 states both).
