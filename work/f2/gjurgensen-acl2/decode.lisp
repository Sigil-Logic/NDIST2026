; PQ-TFTP F2 in ACL2: the decoder.

(in-package "PQT")

(include-book "wellformed")
(include-book "kestrel/lists-light/nthcdr" :dir :system)
(include-book "kestrel/lists-light/take" :dir :system)

(local (include-book "kestrel/arithmetic-light/natp" :dir :system))
(local (include-book "kestrel/bv/unsigned-byte-p" :dir :system))
(local (include-book "kestrel/lists-light/len" :dir :system))
(local (include-book "kestrel/utilities/arith-fix-and-equiv" :dir :system))
(local (include-book "kestrel/utilities/ordinals" :dir :system))

(local (include-book "std/basic/controlled-configuration" :dir :system))
(local (acl2::controlled-configuration))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defxdoc decoding
  :parents (f2-codec)
  :short "The decoder: a datagram, under limits, to a packet or a failure."
  :long
  (xdoc::topstring
   (xdoc::p
    "@(tsee decode) reads a datagram from the front,
     making the checks of 06-design.md D-F2-3 in the order D-F2-3 lists them,
     and reports the first failure it meets.
     Its result is a packet or the failure, never both.
     The C decoder's spans into the datagram are octet lists here.")))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(fty::deftagsum decode-result
  :parents (decoding)
  :short "What decoding a datagram gives: a packet, or why there is none."
  (:packet ((get packet)))
  (:failure ((reason decode-error)))
  :pred decode-resultp)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(define parse-be16 ((octets byte-listp))
  :guard (<= 2 (len octets))
  :returns (n ubyte16p
              :hints (("Goal" :in-theory (enable ubyte16p))))
  :parents (decoding)
  :short "The 16-bit integer in a datagram's first two octets,
          most significant first (D-F2-1)."
  (bebytes=>nat (take 2 (byte-list-fix octets))))

(define split-zstring ((octets byte-listp))
  :returns (mv (foundp booleanp)
               (s byte-listp)
               (rest byte-listp))
  :parents (decoding)
  :short "Split off a zero-terminated string."
  :long
  (xdoc::topstring
   (xdoc::p
    "If the octets contain a zero,
     return the octets before the first zero
     and the octets after it.
     If not, report that the string is unterminated."))
  (b* ((octets (byte-list-fix octets))
       ((when (endp octets)) (mv nil nil nil))
       ((when (equal (first octets) 0)) (mv t nil (rest octets)))
       ((mv foundp s rest) (split-zstring (rest octets)))
       ((unless foundp) (mv nil nil nil)))
    (mv t (cons (first octets) s) rest))
  :measure (len octets)
  ///

  (defret len-of-split-zstring.rest
    (<= (len rest) (len octets))
    :rule-classes :linear
    :hints (("Goal" :induct t :in-theory (enable split-zstring))))

  (defret len-of-split-zstring.rest-when-foundp
    (implies foundp
             (< (len rest) (len octets)))
    :rule-classes :linear
    :hints (("Goal" :induct t :in-theory (enable split-zstring)))))

(define decode-options ((octets byte-listp)
                        (count natp)
                        (seen byte-list-listp)
                        (max-options natp))
  :returns (mv (failure maybe-decode-errorp)
               (opts option-listp))
  :parents (decoding)
  :short "Read an option list, pair by pair, to the end of the datagram
          (D-F2-3)."
  :long
  (xdoc::topstring
   (xdoc::p
    "@('count') pairs have been read already,
     and @('seen') holds their names, with ASCII case folded.
     The checks on each pair, in order:
     the limit on pairs, before anything about the new pair is examined;
     a terminated name; a nonempty name;
     a name not equal, ignoring case, to an earlier one;
     a terminated value."))
  (b* ((octets (byte-list-fix octets))
       ((when (endp octets)) (mv nil nil))
       ((when (<= (nfix max-options) (nfix count)))
        (mv (decode-error-too-many-options) nil))
       ((mv foundp name rest) (split-zstring octets))
       ((unless foundp) (mv (decode-error-incomplete-option) nil))
       ((unless (consp name)) (mv (decode-error-empty-option-name) nil))
       (folded (bytes-downcase name))
       ((when (member-equal folded (byte-list-list-fix seen)))
        (mv (decode-error-duplicate-option) nil))
       ((mv foundp value rest) (split-zstring rest))
       ((unless foundp) (mv (decode-error-incomplete-option) nil))
       ((mv failure opts) (decode-options rest
                                          (1+ (nfix count))
                                          (cons folded
                                                (byte-list-list-fix seen))
                                          max-options))
       ((when failure) (mv failure nil)))
    (mv nil (cons (make-option :name name :value value) opts)))
  :measure (len octets))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(define decode-opcode ((opcode ubyte16p) (pq-enabled booleanp))
  :returns (kind symbolp)
  :parents (decoding)
  :short "The kind of packet an opcode names,
          or @('nil') for an unknown opcode (PQT-REQ-101; D-F2-3)."
  (b* ((opcode (ubyte16-fix opcode)))
    (cond ((equal opcode *opcode-rrq*) :rrq)
          ((equal opcode *opcode-wrq*) :wrq)
          ((equal opcode *opcode-data*) :data)
          ((equal opcode *opcode-ack*) :ack)
          ((equal opcode *opcode-error*) :error)
          ((equal opcode *opcode-oack*) :oack)
          ((not pq-enabled) nil)
          ((equal opcode *opcode-keminit*) :keminit)
          ((equal opcode *opcode-kemreply*) :kemreply)
          ((equal opcode *opcode-adata*) :adata)
          ((equal opcode *opcode-aack*) :aack)
          (t nil))))

(define decode-request ((rrqp booleanp)
                        (datagram byte-listp)
                        (limits codec-limitsp))
  :guard (<= 2 (len datagram))
  :returns (result decode-resultp)
  :parents (decoding)
  :short "Decode an RRQ or a WRQ (RFC 1350 Section 5; RFC 2347; D-F2-3)."
  (b* ((datagram (byte-list-fix datagram))
       ((when (< *request-max-len* (len datagram)))
        (decode-result-failure (decode-error-request-too-long)))
       ((mv foundp filename rest) (split-zstring (nthcdr 2 datagram)))
       ((unless foundp)
        (decode-result-failure (decode-error-unterminated-filename)))
       ((unless (consp filename))
        (decode-result-failure (decode-error-empty-filename)))
       ((mv foundp mode rest) (split-zstring rest))
       ((unless foundp)
        (decode-result-failure (decode-error-unterminated-mode)))
       ((mv failure options)
        (decode-options rest 0 nil (codec-limits->max-options limits)))
       ((when failure) (decode-result-failure failure)))
    (decode-result-packet
     (if rrqp
         (make-packet-rrq :filename filename :mode mode :options options)
       (make-packet-wrq :filename filename :mode mode :options options)))))

(define decode-oack ((datagram byte-listp) (limits codec-limitsp))
  :guard (<= 2 (len datagram))
  :returns (result decode-resultp)
  :parents (decoding)
  :short "Decode an OACK (RFC 2347; D-F2-3)."
  (b* ((datagram (byte-list-fix datagram))
       ((when (equal (len datagram) 2))
        (decode-result-failure (decode-error-empty-oack)))
       ((mv failure options)
        (decode-options (nthcdr 2 datagram)
                        0
                        nil
                        (codec-limits->max-options limits)))
       ((when failure) (decode-result-failure failure)))
    (decode-result-packet (make-packet-oack :options options))))

(define decode-err-packet ((datagram byte-listp))
  :guard (<= 2 (len datagram))
  :returns (result decode-resultp)
  :parents (decoding)
  :short "Decode an ERROR (RFC 1350 Section 5; D-F2-3)."
  :long
  (xdoc::topstring
   (xdoc::p
    "Any 16-bit code decodes."))
  (b* ((datagram (byte-list-fix datagram))
       ((when (< (len datagram) 4))
        (decode-result-failure (decode-error-short-header)))
       (code (parse-be16 (nthcdr 2 datagram)))
       ((mv foundp message rest) (split-zstring (nthcdr 4 datagram)))
       ((unless foundp)
        (decode-result-failure (decode-error-unterminated-message)))
       ((when (consp rest))
        (decode-result-failure (decode-error-trailing-bytes))))
    (decode-result-packet (make-packet-error :code code :message message))))

(define decode-data ((datagram byte-listp) (limits codec-limitsp))
  :guard (<= 2 (len datagram))
  :returns (result decode-resultp)
  :parents (decoding)
  :short "Decode a DATA (RFC 1350 Section 5; RFC 2348; D-F2-3)."
  (b* ((datagram (byte-list-fix datagram))
       ((when (< (len datagram) 4))
        (decode-result-failure (decode-error-short-header)))
       (payload (nthcdr 4 datagram))
       ((when (< (codec-limits->max-payload limits) (len payload)))
        (decode-result-failure (decode-error-payload-too-long))))
    (decode-result-packet
     (make-packet-data :block (parse-be16 (nthcdr 2 datagram))
                       :payload payload))))

(define decode-ack ((datagram byte-listp))
  :guard (<= 2 (len datagram))
  :returns (result decode-resultp)
  :parents (decoding)
  :short "Decode an ACK (RFC 1350 Section 5; D-F2-3)."
  (b* ((datagram (byte-list-fix datagram))
       ((when (< (len datagram) 4))
        (decode-result-failure (decode-error-short-header)))
       ((when (< 4 (len datagram)))
        (decode-result-failure (decode-error-bad-length))))
    (decode-result-packet
     (make-packet-ack :block (parse-be16 (nthcdr 2 datagram))))))

(define decode-handshake ((keminitp booleanp) (datagram byte-listp))
  :guard (<= 2 (len datagram))
  :returns (result decode-resultp)
  :parents (decoding)
  :short "Decode a KEMINIT or a KEMREPLY (D-F2-2; D-F2-3; PQT-REQ-110)."
  (b* ((datagram (byte-list-fix datagram))
       ((when (< (len datagram) 4))
        (decode-result-failure (decode-error-short-header)))
       (version (nth 2 datagram))
       (suite (nth 3 datagram))
       ((unless (and (equal version *hs-version*)
                     (equal suite *suite-v1*)))
        (decode-result-failure (decode-error-bad-hs-version)))
       (body (nthcdr 4 datagram)))
    (if keminitp
        (if (equal (len body) (+ *hs-nonce-len* *kem-ct-len*))
            (decode-result-packet
             (make-packet-keminit :version version
                                  :suite suite
                                  :nonce (take *hs-nonce-len* body)
                                  :ct (nthcdr *hs-nonce-len* body)))
          (decode-result-failure (decode-error-bad-length)))
      (if (equal (len body) (+ *sid-len* *tag-len*))
          (decode-result-packet
           (make-packet-kemreply :version version
                                 :suite suite
                                 :sid (take *sid-len* body)
                                 :confirm (nthcdr *sid-len* body)))
        (decode-result-failure (decode-error-bad-length))))))

(define decode-adata ((datagram byte-listp) (limits codec-limitsp))
  :guard (<= 2 (len datagram))
  :returns (result decode-resultp)
  :parents (decoding)
  :short "Decode an ADATA (D-F2-2; D-F2-3; PQT-SC-110.2)."
  :long
  (xdoc::topstring
   (xdoc::p
    "The tag is the last 32 octets;
     the payload is what lies between the block number and the tag."))
  (b* ((datagram (byte-list-fix datagram))
       ((when (< (len datagram) 4))
        (decode-result-failure (decode-error-short-header)))
       ((when (< (len datagram) (+ 4 *tag-len*)))
        (decode-result-failure (decode-error-bad-length)))
       (body (nthcdr 4 datagram))
       (payload-len (- (len body) *tag-len*))
       ((when (< (codec-limits->max-payload limits) payload-len))
        (decode-result-failure (decode-error-payload-too-long))))
    (decode-result-packet
     (make-packet-adata :block (parse-be16 (nthcdr 2 datagram))
                        :payload (take payload-len body)
                        :tag (nthcdr payload-len body)))))

(define decode-aack ((datagram byte-listp))
  :guard (<= 2 (len datagram))
  :returns (result decode-resultp)
  :parents (decoding)
  :short "Decode an AACK (D-F2-2; D-F2-3)."
  (b* ((datagram (byte-list-fix datagram))
       ((when (< (len datagram) 4))
        (decode-result-failure (decode-error-short-header)))
       ((unless (equal (len datagram) (+ 4 *tag-len*)))
        (decode-result-failure (decode-error-bad-length))))
    (decode-result-packet
     (make-packet-aack :block (parse-be16 (nthcdr 2 datagram))
                       :tag (nthcdr 4 datagram)))))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(define decode ((datagram byte-listp) (limits codec-limitsp))
  :returns (result decode-resultp)
  :parents (decoding)
  :short "Decode a datagram under limits, as @('pqt_decode') does (D-F2-3)."
  (b* ((datagram (byte-list-fix datagram))
       ((when (endp datagram))
        (decode-result-failure (decode-error-empty)))
       ((when (endp (rest datagram)))
        (decode-result-failure (decode-error-short-header)))
       (kind (decode-opcode (parse-be16 datagram)
                            (codec-limits->pq-enabled limits))))
    (case kind
      (:rrq (decode-request t datagram limits))
      (:wrq (decode-request nil datagram limits))
      (:data (decode-data datagram limits))
      (:ack (decode-ack datagram))
      (:error (decode-err-packet datagram))
      (:oack (decode-oack datagram limits))
      (:keminit (decode-handshake t datagram))
      (:kemreply (decode-handshake nil datagram))
      (:adata (decode-adata datagram limits))
      (:aack (decode-aack datagram))
      (otherwise (decode-result-failure (decode-error-unknown-opcode))))))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; The definitions that a proof about decoding an arbitrary datagram opens:
;; the dispatch on the opcode and the decoder of each kind of packet.

(deftheory decoder-definitions
  '(decode
    decode-opcode
    decode-request
    decode-oack
    decode-err-packet
    decode-data
    decode-ack
    decode-handshake
    decode-adata
    decode-aack))
