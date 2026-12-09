; PQ-TFTP F2 in ACL2: well-formed packets and limits.

(in-package "PQT")

(include-book "serialize")
(include-book "kestrel/fty/byte-list-list" :dir :system)

(local (include-book "kestrel/bv/unsigned-byte-p" :dir :system))

(local (include-book "std/basic/controlled-configuration" :dir :system))
(local (acl2::controlled-configuration))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defxdoc well-formedness
  :parents (f2-codec)
  :short "The constraints that relate a packet's fields to the wire format,
          and the ranges of the codec's limits."
  :long
  (xdoc::topstring
   (xdoc::p
    "Three predicates on packets, each stated apart from the types:")
   (xdoc::ul
    (xdoc::li
     "@(tsee packet-wfp): the packet is one the decoder can return,
      under some limits.
      Its strings are zero-terminated on the wire,
      so they contain no zero octet;
      a filename and an option name are nonempty;
      option names are distinct, ignoring ASCII case;
      an OACK names an option;
      a request is at most 512 octets;
      and a PQ packet's fields have the lengths D-F2-2 fixes,
      with handshake version and suite 1.")
    (xdoc::li
     "@(tsee packet-within-limitsp): the packet respects given limits:
      its payload, its number of options,
      and whether PQ opcodes are recognized.")
    (xdoc::li
     "@(tsee packet-encodablep): the packet is one the encoder accepts
      (D-F2-4)."))))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defconst *blksize-min* 8)              ; RFC 2348; PQT_BLKSIZE_MIN
(defconst *blksize-rfc-max* 65464)      ; RFC 2348; PQT_BLKSIZE_RFC_MAX
(defconst *request-max-len* 512)        ; RFC 2347; PQT_REQUEST_MAX_LEN
(defconst *options-cap* 16)             ; PQT-PAR-05; PQT_OPTIONS_CAP
(defconst *error-code-max* 8)           ; PQT-REQ-105
(defconst *hs-version* 1)               ; D-F2-2; PQT_HS_VERSION
(defconst *suite-v1* 1)                 ; D-F2-2; PQT_SUITE_V1
(defconst *hs-nonce-len* 32)            ; D-F2-2; PQT_HS_NONCE_LEN
(defconst *kem-ct-len* 1088)            ; D-F2-2; PQT_KEM_CT_LEN
(defconst *sid-len* 8)                  ; D-F2-2; PQT_SID_LEN
(defconst *tag-len* 32)                 ; D-F2-2; PQT_TAG_LEN

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(define zero-freep ((s byte-listp))
  :returns (yes/no booleanp)
  :parents (well-formedness)
  :short "Whether a string contains no zero octet,
          so that its terminating zero ends it (RFC 1350 Section 5)."
  (not (member-equal 0 (byte-list-fix s))))

(define byte-downcase ((b bytep))
  :returns (lower bytep
                  :hints (("Goal" :in-theory (enable bytep byte-fix))))
  :parents (well-formedness)
  :short "An octet with ASCII upper case mapped to lower case."
  (b* ((b (byte-fix b)))
    (if (and (<= (char-code #\A) b)
             (<= b (char-code #\Z)))
        (+ b (- (char-code #\a) (char-code #\A)))
      b)))

(define bytes-downcase ((s byte-listp))
  :returns (lower byte-listp)
  :parents (well-formedness)
  :short "A string with ASCII upper case mapped to lower case."
  (if (endp s)
      nil
    (cons (byte-downcase (first s))
          (bytes-downcase (rest s)))))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(define option-wfp ((opt optionp))
  :returns (yes/no booleanp)
  :parents (well-formedness)
  :short "Whether an option's name is nonempty
          and its name and value contain no zero octet
          (RFC 2347; D-F2-3; PQT-REQ-102)."
  (b* (((option opt) opt))
    (and (consp opt.name)
         (zero-freep opt.name)
         (zero-freep opt.value))))

(define option-list-wfp ((opts option-listp))
  :returns (yes/no booleanp)
  :parents (well-formedness)
  :short "Whether every option of a list is well formed."
  (or (endp opts)
      (and (option-wfp (first opts))
           (option-list-wfp (rest opts)))))

(define option-folded-names ((opts option-listp))
  :returns (names byte-list-listp)
  :parents (well-formedness)
  :short "The names of a list of options, with ASCII case folded."
  (if (endp opts)
      nil
    (cons (bytes-downcase (option->name (first opts)))
          (option-folded-names (rest opts)))))

(define options-wfp ((opts option-listp))
  :returns (yes/no booleanp)
  :parents (well-formedness)
  :short "Whether a list of options is well formed,
          and names no option twice, in any case
          (RFC 2347; PQT-REQ-109)."
  (and (option-list-wfp opts)
       (no-duplicatesp-equal (option-folded-names opts))))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(define request-fields-wfp ((filename byte-listp)
                            (mode byte-listp)
                            (options option-listp))
  :returns (yes/no booleanp)
  :parents (well-formedness)
  :short "Whether the fields of an RRQ or WRQ are well formed
          (RFC 1350 Section 5; RFC 2347; PQT-REQ-102)."
  :long
  (xdoc::topstring
   (xdoc::p
    "The filename is nonempty.
     The mode may be empty: the codec decodes an empty mode,
     and F1 refuses it (D-F2-3; PQT-REQ-108)."))
  (and (consp filename)
       (zero-freep filename)
       (zero-freep mode)
       (options-wfp options)))

(define packet-wfp ((p packetp))
  :returns (yes/no booleanp)
  :parents (well-formedness)
  :short "Whether a packet is one the decoder can return, under some limits."
  :long
  (xdoc::topstring
   (xdoc::p
    "A request is at most 512 octets on the wire
     (RFC 2347; D-F2-3; PQT-REQ-102).
     An ERROR's message contains no zero octet;
     its code is any 16-bit value (D-F2-3).
     An OACK names at least one option (D-F2-3).
     A PQ packet has handshake version and suite 1 (PQT-REQ-110)
     and the field lengths of D-F2-2.
     DATA and ACK have no constraint beyond their types."))
  (packet-case
   p
   :rrq (and (request-fields-wfp p.filename p.mode p.options)
             (<= (len (serialize-packet p)) *request-max-len*))
   :wrq (and (request-fields-wfp p.filename p.mode p.options)
             (<= (len (serialize-packet p)) *request-max-len*))
   :data t
   :ack t
   :error (zero-freep p.message)
   :oack (and (consp p.options)
              (options-wfp p.options))
   :keminit (and (equal p.version *hs-version*)
                 (equal p.suite *suite-v1*)
                 (equal (len p.nonce) *hs-nonce-len*)
                 (equal (len p.ct) *kem-ct-len*))
   :kemreply (and (equal p.version *hs-version*)
                  (equal p.suite *suite-v1*)
                  (equal (len p.sid) *sid-len*)
                  (equal (len p.confirm) *tag-len*))
   :adata (equal (len p.tag) *tag-len*)
   :aack (equal (len p.tag) *tag-len*)))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(define codec-limits-wfp ((limits codec-limitsp))
  :returns (yes/no booleanp)
  :parents (well-formedness)
  :short "Whether limits are in the ranges @('pqt_codec.h') requires."
  :long
  (xdoc::topstring
   (xdoc::p
    "The payload limit is at least RFC 2348's minimum block size
     and at most its maximum;
     a build's own ceiling (PQT-PAR-01) is lower still,
     but the codec does not know the build.
     The option limit is between 1 and PQT-PAR-05."))
  (b* (((codec-limits limits) limits))
    (and (<= *blksize-min* limits.max-payload)
         (<= limits.max-payload *blksize-rfc-max*)
         (<= 1 limits.max-options)
         (<= limits.max-options *options-cap*))))

(defconst *permissive-limits*
  (make-codec-limits :max-payload *blksize-rfc-max*
                     :max-options *options-cap*
                     :pq-enabled t))

(define packet-within-limitsp ((p packetp) (limits codec-limitsp))
  :returns (yes/no booleanp)
  :parents (well-formedness)
  :short "Whether a packet respects the limits it is decoded under."
  :long
  (xdoc::topstring
   (xdoc::p
    "A DATA or ADATA payload is at most the payload limit
     (PQT-REQ-104; PQT-SC-110.2).
     A request or OACK has at most the option limit's pairs
     (PQT-REQ-109).
     A PQ packet needs the PQ opcodes enabled (PQT-REQ-101)."))
  (b* (((codec-limits limits) limits))
    (packet-case
     p
     :rrq (<= (len p.options) limits.max-options)
     :wrq (<= (len p.options) limits.max-options)
     :data (<= (len p.payload) limits.max-payload)
     :ack t
     :error t
     :oack (<= (len p.options) limits.max-options)
     :keminit limits.pq-enabled
     :kemreply limits.pq-enabled
     :adata (and limits.pq-enabled
                 (<= (len p.payload) limits.max-payload))
     :aack limits.pq-enabled)))

(define packet-encodablep ((p packetp))
  :returns (yes/no booleanp)
  :parents (well-formedness)
  :short "Whether the encoder accepts a packet (D-F2-4)."
  :long
  (xdoc::topstring
   (xdoc::p
    "D-F2-4 describes these as the packets
     whose encoding decodes back to the same packet
     under the most permissive limits:
     well formed, and within @('*permissive-limits*').
     Its list of refusals adds one condition that description does not:
     an ERROR's code is at most 8 (PQT-REQ-105; PQT-SC-105.1),
     though every 16-bit code decodes."))
  (and (packet-wfp p)
       (packet-within-limitsp p *permissive-limits*)
       (or (not (packet-case p :error))
           (<= (packet-error->code p) *error-code-max*))))
