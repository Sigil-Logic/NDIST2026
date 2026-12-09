; PQ-TFTP F2 in ACL2: the packet and option codec's types.

(in-package "PQT")

(include-book "centaur/fty/top" :dir :system)
(include-book "kestrel/fty/byte-list" :dir :system)
(include-book "kestrel/fty/ubyte8" :dir :system)
(include-book "kestrel/fty/ubyte16" :dir :system)
(include-book "xdoc/constructors" :dir :system)

(local (include-book "std/basic/controlled-configuration" :dir :system))
(local (acl2::controlled-configuration))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defxdoc codec-types
  :parents (f2-codec)
  :short "The values the codec decodes datagrams into and encodes from."
  :long
  (xdoc::topstring
   (xdoc::p
    "These types are structural: they fix each field's kind and width,
     and nothing else.
     The constraints that relate a packet's fields to the wire format
     (no zero octet inside a string, the fixed lengths of the PQ fields,
     distinct option names, and so on)
     are stated separately, as well-formedness predicates,
     so that a packet the decoder accepts but the encoder refuses
     can still be named.")))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(fty::defprod option
  :parents (codec-types)
  :short "One option of a request or an OACK."
  :long
  (xdoc::topstring
   (xdoc::p
    "The name and the value as they appear on the wire,
     without their terminating zero octets,
     and with the case the name arrived in
     (RFC 2347; 06-design.md D-F2-4)."))
  ((name byte-list)
   (value byte-list))
  :pred optionp)

(fty::deflist option-list
  :parents (codec-types)
  :short "A list of options, in wire order."
  :elt-type option
  :true-listp t
  :elementp-of-nil nil
  :pred option-listp)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(fty::deftagsum packet
  :parents (codec-types)
  :short "A packet of TFTP or of its PQ extension."
  :long
  (xdoc::topstring
   (xdoc::p
    "One summand per opcode, with the fields that opcode carries
     (06-design.md D-F2-1 and D-F2-2; PQT-REQ-101).
     The six base packets are those of RFC 1350 Section 5 and RFC 2347;
     the four PQ packets are this design's.")
   (xdoc::p
    "Strings (a filename, a mode, an option name or value, an ERROR message)
     are octet lists without their terminating zero.
     A block number is 16 bits wide (PQT-SC-104.1).
     An ERROR's code is any 16-bit value,
     since any 16-bit code decodes (D-F2-3).
     A PQ packet's handshake version and suite are octets,
     and its nonce, ciphertext, session id, confirmation, and tag
     are octet lists of any length;
     the lengths D-F2-2 fixes are part of well-formedness."))
  (:rrq ((filename byte-list)
         (mode byte-list)
         (options option-list)))
  (:wrq ((filename byte-list)
         (mode byte-list)
         (options option-list)))
  (:data ((block ubyte16)
          (payload byte-list)))
  (:ack ((block ubyte16)))
  (:error ((code ubyte16)
           (message byte-list)))
  (:oack ((options option-list)))
  (:keminit ((version ubyte8)
             (suite ubyte8)
             (nonce byte-list)
             (ct byte-list)))
  (:kemreply ((version ubyte8)
              (suite ubyte8)
              (sid byte-list)
              (confirm byte-list)))
  (:adata ((block ubyte16)
           (payload byte-list)
           (tag byte-list)))
  (:aack ((block ubyte16)
          (tag byte-list)))
  :pred packetp)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(fty::defprod codec-limits
  :parents (codec-types)
  :short "The limits a datagram is decoded under."
  :long
  (xdoc::topstring
   (xdoc::p
    "The largest DATA or ADATA payload,
     the most option pairs a request or OACK may carry,
     and whether the PQ opcodes are recognized
     (pqt_codec.h, @('pqt_codec_limits')).
     The ranges the header requires of the first two
     are part of well-formedness, not of this type."))
  ((max-payload ubyte16)
   (max-options ubyte16)
   (pq-enabled bool))
  :pred codec-limitsp)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(fty::deftagsum decode-error
  :parents (codec-types)
  :short "Why a datagram failed to decode."
  :long
  (xdoc::topstring
   (xdoc::p
    "One summand for each failure @('pqt_codec.h') names
     (@('PQT_DEC_EMPTY') to @('PQT_DEC_EMPTY_OACK')),
     in the header's order.
     D-F2-3 says which one a datagram with several faults reports."))
  (:empty ())
  (:short-header ())
  (:unknown-opcode ())
  (:request-too-long ())
  (:unterminated-filename ())
  (:empty-filename ())
  (:unterminated-mode ())
  (:incomplete-option ())
  (:empty-option-name ())
  (:duplicate-option ())
  (:too-many-options ())
  (:payload-too-long ())
  (:bad-length ())
  (:unterminated-message ())
  (:trailing-bytes ())
  (:bad-hs-version ())
  (:empty-oack ())
  :pred decode-errorp)

(fty::defoption maybe-decode-error
  decode-error
  :parents (codec-types)
  :pred maybe-decode-errorp)
