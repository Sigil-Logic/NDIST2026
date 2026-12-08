; PQ-TFTP F2 in ACL2: decoding and encoding are inverses.

(in-package "PQT")

(include-book "decode")
(include-book "encode")
(include-book "kestrel/lists-light/intersectp-equal" :dir :system)

(local (include-book "library-extensions"))
(local (include-book "kestrel/arithmetic-light/natp" :dir :system))
(local (include-book "kestrel/arithmetic-light/plus" :dir :system))
(local (include-book "kestrel/bv/unsigned-byte-p" :dir :system))
(local (include-book "kestrel/lists-light/len" :dir :system))
(local (include-book "kestrel/lists-light/no-duplicatesp-equal" :dir :system))
(local (include-book "kestrel/utilities/arith-fix-and-equiv" :dir :system))
(local (include-book "kestrel/utilities/ordinals" :dir :system))

(local (include-book "std/basic/controlled-configuration" :dir :system))
(local (acl2::controlled-configuration))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defxdoc round-trip
  :parents (f2-codec)
  :short "Decoding inverts serialization, and serialization inverts decoding
          (PQT-REQ-107)."
  :long
  (xdoc::topstring
   (xdoc::p
    "PQT-REQ-107 asks for two round trips.
     The first, decoding an encoding, holds:
     @('decode-of-serialize-packet') says that
     a well-formed packet's octets decode to that packet
     under any limits it respects,
     and @('decode-of-encode') that
     whatever the encoder produces
     decodes back under the most permissive limits, as D-F2-4 says.")
   (xdoc::p
    "The second, encoding a decoding, holds for serialization:
     @('serialize-packet-of-decode') says that
     the packet a datagram decodes to serializes to that datagram.
     It holds for the encoder only when the packet is not
     an ERROR with a code above 8 (@('encode-of-decode')).
     Any 16-bit code decodes (D-F2-3),
     but the encoder refuses a code above 8 (PQT-SC-105.1).
     @('pqt-req-107-fails-for-error-9') gives a datagram
     for which the second round trip fails.")
   (xdoc::p
    "What decodes is well formed (@('packet-wfp-of-decode'))
     and within the limits it was decoded under
     (@('packet-within-limitsp-of-decode')).")))

(local (xdoc::set-default-parents round-trip))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defrule len-of-serialize-be16
  (equal (len (serialize-be16 n))
         2)
  :enable serialize-be16)

(defrule parse-be16-of-append-serialize-be16
  (equal (parse-be16 (append (serialize-be16 n) rest))
         (ubyte16-fix n))
  :enable (serialize-be16 parse-be16 ubyte16-fix ubyte16p))

(defrule parse-be16-of-serialize-be16
  (equal (parse-be16 (serialize-be16 n))
         (ubyte16-fix n))
  :use (:instance parse-be16-of-append-serialize-be16 (rest nil))
  :disable parse-be16-of-append-serialize-be16)

(defrule parse-be16-of-cons-cons
  (implies (syntaxp (not (equal rest ''nil)))
           (equal (parse-be16 (cons a (cons b rest)))
                  (parse-be16 (list a b))))
  :enable parse-be16)

(defrule nthcdr-2-of-append-serialize-be16
  (equal (nthcdr 2 (append (serialize-be16 n) rest))
         rest)
  :enable serialize-be16)

(defrule nthcdr-2-of-serialize-be16
  (equal (nthcdr 2 (serialize-be16 n))
         nil)
  :use (:instance nthcdr-2-of-append-serialize-be16 (rest nil))
  :disable nthcdr-2-of-append-serialize-be16)

(local
 (defruled split-zstring-of-append-zero
   (implies (not (member-equal 0 (byte-list-fix s)))
            (equal (split-zstring (append s (cons 0 rest)))
                   (mv t (byte-list-fix s) (byte-list-fix rest))))
   :induct (len s)
   :enable (split-zstring binary-append (:induction len))
   :expand ((split-zstring (cons (car s) (append (cdr s) (cons 0 rest)))))))

(defrule split-zstring-of-append-serialize-zstring
  (implies (zero-freep s)
           (equal (split-zstring (append (serialize-zstring s) rest))
                  (mv t (byte-list-fix s) (byte-list-fix rest))))
  :enable (serialize-zstring zero-freep split-zstring-of-append-zero))

(defrule split-zstring-of-serialize-zstring
  (implies (zero-freep s)
           (equal (split-zstring (serialize-zstring s))
                  (mv t (byte-list-fix s) nil)))
  :use (:instance split-zstring-of-append-serialize-zstring (rest nil))
  :disable split-zstring-of-append-serialize-zstring)

(defrule consp-of-serialize-zstring
  (consp (serialize-zstring s))
  :rule-classes :type-prescription
  :enable serialize-zstring)

(defrule consp-of-serialize-options
  (equal (consp (serialize-options opts))
         (consp opts))
  :expand ((serialize-options opts))
  :enable serialize-option)

(defrule len-of-serialize-options-when-consp
  (implies (consp opts)
           (< 0 (len (serialize-options opts))))
  :rule-classes :linear
  :expand ((serialize-options opts))
  :enable (serialize-option serialize-zstring))

;; The induction for decoding a serialized option list: one pair at a time,
;; counting the pairs and collecting their folded names.

(defun decode-options-of-serialize-options-induct (opts count seen)
  (if (endp opts)
      (list count seen)
    (decode-options-of-serialize-options-induct
     (cdr opts)
     (1+ count)
     (cons (bytes-downcase (option->name (car opts))) seen))))

(defrule decode-options-of-serialize-options
  (implies (and (option-list-wfp opts)
                (no-duplicatesp-equal (option-folded-names opts))
                (byte-list-listp seen)
                (not (intersectp-equal (option-folded-names opts) seen))
                (natp count)
                (<= (+ count (len opts)) (nfix max-options)))
           (equal (decode-options (serialize-options opts)
                                  count
                                  seen
                                  max-options)
                  (mv nil (option-list-fix opts))))
  :induct (decode-options-of-serialize-options-induct opts count seen)
  :enable (decode-options
           serialize-options
           serialize-option
           option-list-wfp
           option-wfp
           option-folded-names))

(defrule decode-of-serialize-packet
  :short "Decoding a well-formed packet's serialization, under limits it
          respects, gives the packet back (PQT-REQ-107)."
  (implies (and (packet-wfp p)
                (packet-within-limitsp p limits))
           (equal (decode (serialize-packet p) limits)
                  (decode-result-packet p)))
  :enable (decode
           decode-opcode
           decode-request
           decode-oack
           decode-err-packet
           decode-data
           decode-ack
           decode-handshake
           decode-adata
           decode-aack
           serialize-packet
           packet-wfp
           packet-within-limitsp
           request-fields-wfp
           options-wfp
           bytep-when-ubyte8p))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defrule serialize-be16-of-parse-be16
  (implies (<= 2 (len x))
           (equal (serialize-be16 (parse-be16 x))
                  (take 2 (byte-list-fix x))))
  :enable (serialize-be16 parse-be16 ubyte16-fix ubyte16p)
  :use (:instance acl2::nat=>bebytes-of-bebytes=>nat
                  (acl2::digits (take 2 (byte-list-fix x))))
  :disable acl2::nat=>bebytes-of-bebytes=>nat)

(defrule append-serialize-zstring-of-split-zstring
  (b* (((mv foundp s rest) (split-zstring octets)))
    (implies foundp
             (equal (append (serialize-zstring s) rest)
                    (byte-list-fix octets))))
  :induct (split-zstring octets)
  :enable (split-zstring serialize-zstring))

(defrule serialize-zstring-of-split-zstring
  (b* (((mv foundp s rest) (split-zstring octets)))
    (implies (and foundp
                  (not (consp rest)))
             (equal (serialize-zstring s)
                    (byte-list-fix octets))))
  :use (append-serialize-zstring-of-split-zstring
        byte-listp-of-split-zstring.rest)
  :disable (append-serialize-zstring-of-split-zstring
            byte-listp-of-split-zstring.rest))

(defrule serialize-options-of-decode-options
  (b* (((mv failure opts) (decode-options octets count seen max-options)))
    (implies (not failure)
             (equal (serialize-options opts)
                    (byte-list-fix octets))))
  :induct (decode-options octets count seen max-options)
  :enable (decode-options serialize-options serialize-option))

(local
 (defruled datagram-as-opcode-and-rest
   (implies (<= 2 (len d))
            (equal (append (serialize-be16 (parse-be16 d))
                           (nthcdr 2 (byte-list-fix d)))
                   (byte-list-fix d)))))

(local
 (defruled serialize-packet-of-decode-when-byte-listp
   (b* ((result (decode d limits)))
     (implies (and (byte-listp d)
                   (decode-result-case result :packet))
              (equal (serialize-packet (decode-result-packet->get result))
                     d)))
   :use (datagram-as-opcode-and-rest
         (:instance nthcdr-as-cons-nth (x d) (n 2))
         (:instance nthcdr-as-cons-nth (x d) (n 3)))
   :enable (decode
            decode-opcode
            decode-request
            decode-oack
            decode-err-packet
            decode-data
            decode-ack
            decode-handshake
            decode-adata
            decode-aack
            serialize-packet)
   :disable ((:e serialize-be16))))

(defrule serialize-packet-of-decode
  :short "Serializing the packet a datagram decodes to
          gives the datagram back (PQT-REQ-107)."
  (b* ((result (decode d limits)))
    (implies (decode-result-case result :packet)
             (equal (serialize-packet (decode-result-packet->get result))
                    (byte-list-fix d))))
  :use (:instance serialize-packet-of-decode-when-byte-listp
                  (d (byte-list-fix d))))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defrule zero-freep-of-split-zstring.s
  (b* (((mv foundp s &) (split-zstring octets)))
    (implies foundp
             (zero-freep s)))
  :induct (split-zstring octets)
  :enable (split-zstring zero-freep))

(defrule option-list-wfp-of-decode-options
  (b* (((mv failure opts) (decode-options octets count seen max-options)))
    (implies (not failure)
             (option-list-wfp opts)))
  :induct (decode-options octets count seen max-options)
  :enable (decode-options option-list-wfp option-wfp))

(defrule no-duplicatesp-of-option-folded-names-of-decode-options
  (b* (((mv failure opts) (decode-options octets count seen max-options)))
    (implies (not failure)
             (and (no-duplicatesp-equal (option-folded-names opts))
                  (not (intersectp-equal (option-folded-names opts)
                                         (byte-list-list-fix seen))))))
  :induct (decode-options octets count seen max-options)
  :enable (decode-options option-folded-names))

(defrule len-of-decode-options.opts-bound
  (b* (((mv failure opts) (decode-options octets count seen max-options)))
    (implies (and (not failure)
                  (<= (nfix count) (nfix max-options)))
             (<= (+ (nfix count) (len opts))
                 (nfix max-options))))
  :rule-classes :linear
  :induct (decode-options octets count seen max-options)
  :enable decode-options)

(defrule consp-of-decode-options.opts
  (b* (((mv failure opts) (decode-options octets count seen max-options)))
    (implies (not failure)
             (equal (consp opts)
                    (consp (byte-list-fix octets)))))
  :use (serialize-options-of-decode-options
        (:instance consp-of-serialize-options
                   (opts (mv-nth 1 (decode-options
                                    octets count seen max-options)))))
  :disable (serialize-options-of-decode-options
            consp-of-serialize-options))

(defrule packet-wfp-of-decode
  :short "A datagram decodes, if at all, to a well-formed packet."
  (b* ((result (decode d limits)))
    (implies (decode-result-case result :packet)
             (packet-wfp (decode-result-packet->get result))))
  :use serialize-packet-of-decode
  :enable (decode
           decode-opcode
           decode-request
           decode-oack
           decode-err-packet
           decode-data
           decode-ack
           decode-handshake
           decode-adata
           decode-aack
           packet-wfp
           request-fields-wfp
           options-wfp)
  :disable serialize-packet-of-decode)

(defrule packet-within-limitsp-of-decode
  :short "A datagram decodes, if at all,
          to a packet within the limits it was decoded under."
  (b* ((result (decode d limits)))
    (implies (decode-result-case result :packet)
             (packet-within-limitsp (decode-result-packet->get result)
                                    limits)))
  :enable (decode
           decode-opcode
           decode-request
           decode-oack
           decode-err-packet
           decode-data
           decode-ack
           decode-handshake
           decode-adata
           decode-aack
           packet-within-limitsp))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defruled packet-within-permissive-limits-when-within-limits
  (implies (and (packet-within-limitsp p limits)
                (codec-limits-wfp limits))
           (packet-within-limitsp p *permissive-limits*))
  :enable (packet-within-limitsp codec-limits-wfp))

(defrule decode-of-encode
  :short "What the encoder produces decodes back to the packet encoded,
          under the most permissive limits (PQT-REQ-107; D-F2-4)."
  (b* (((mv erp octets) (encode p)))
    (implies (not erp)
             (equal (decode octets *permissive-limits*)
                    (decode-result-packet p))))
  :enable (encode packet-encodablep))

(defrule encode-of-decode
  :short "Encoding the packet a datagram decodes to
          gives the datagram back,
          except for an ERROR with a code above 8 (PQT-REQ-107)."
  (b* ((result (decode d limits))
       (p (decode-result-packet->get result)))
    (implies (and (decode-result-case result :packet)
                  (codec-limits-wfp limits)
                  (not (and (packet-case p :error)
                            (< *error-code-max* (packet-error->code p)))))
             (equal (encode p)
                    (mv nil (byte-list-fix d)))))
  :use (:instance packet-within-permissive-limits-when-within-limits
                  (p (decode-result-packet->get (decode d limits))))
  :enable (encode packet-encodablep))

(defrule encode-refuses-error-above-8
  :short "The encoder refuses every ERROR with a code above 8,
          though such an ERROR decodes (PQT-SC-105.1; D-F2-4)."
  (implies (and (packet-case p :error)
                (< *error-code-max* (packet-error->code p)))
           (mv-nth 0 (encode p)))
  :enable (encode packet-encodablep))

(defrule pqt-req-107-fails-for-error-9
  :short "A datagram that decodes, to an ERROR with code 9,
          whose decoding the encoder refuses,
          so PQT-REQ-107's second round trip fails for it."
  (b* ((d (list 0 5 0 9 0))
       (p (make-packet-error :code 9 :message nil)))
    (and (equal (decode d limits)
                (decode-result-packet p))
         (mv-nth 0 (encode p))))
  :enable (decode decode-opcode decode-err-packet))
