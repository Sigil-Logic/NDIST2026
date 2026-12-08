; PQ-TFTP F2 in ACL2: the packet and option codec.

(in-package "PQT")

(include-book "types")
(include-book "serialize")
(include-book "wellformed")
(include-book "encode")
(include-book "decode")
(include-book "roundtrip")
(include-book "criteria")
(include-book "rfc-divergences")

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defxdoc f2-codec
  :parents (acl2::top)
  :short "A specification of PQ-TFTP's packet and option codec, part F2."
  :long
  (xdoc::topstring
   (xdoc::p
    "The codec turns datagrams into packets and packets into datagrams,
     as the NDIST 2026 PQ-TFTP ICD specifies:
     the requirements PQT-REQ-101 to PQT-REQ-110 of 03-requirements.md,
     the design decisions D-F2-1 to D-F2-4 of 06-design.md,
     and the header @('pqt_codec.h').")))
