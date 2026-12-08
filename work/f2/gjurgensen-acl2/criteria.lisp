; PQ-TFTP F2 in ACL2: the success criteria of PQT-REQ-101 to PQT-REQ-110.

(in-package "PQT")

(include-book "roundtrip")
(include-book "kestrel/utilities/strings/strings-codes" :dir :system)

(local (include-book "kestrel/arithmetic-light/natp" :dir :system))
(local (include-book "kestrel/lists-light/len" :dir :system))
(local (include-book "kestrel/lists-light/no-duplicatesp-equal" :dir :system))
(local (include-book "kestrel/utilities/arith-fix-and-equiv" :dir :system))

(local (include-book "std/basic/controlled-configuration" :dir :system))
(local (acl2::controlled-configuration))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defxdoc success-criteria
  :parents (f2-codec)
  :short "The success criteria of PQT-REQ-101 to PQT-REQ-110, as theorems."
  :long
  (xdoc::topstring
   (xdoc::p
    "Each criterion of 03-requirements.md that is about the codec
     is a theorem below or elsewhere in the model.")
   (xdoc::ul
    (xdoc::li
     "PQT-SC-101.1, 101.2 and 101.3:
      @('decode-is-unknown-opcode') says that a datagram decodes
      as an unknown opcode exactly when @(tsee decode-opcode) knows no kind,
      and @('packet-kind-of-decode') that a packet decoded
      has the kind its opcode names.
      @('decode-oack-opcode'), @('decode-opcode-0'), @('decode-opcode-7')
      and @('decode-adata-opcode-without-pq') follow from them.")
    (xdoc::li
     "PQT-SC-102.1:
      each malformed shape has its own @(tsee decode-error) value,
      and D-F2-3 says which one a datagram with several faults reports.")
    (xdoc::li
     "PQT-SC-102.3, and the second half of PQT-SC-109.2:
      @('serialize-packet-of-decode') says that
      a datagram that decodes is the serialization of what it decodes to,
      so no option string is dropped.")
    (xdoc::li
     "PQT-SC-104.1: a block number is a @('ubyte16').")
    (xdoc::li
     "PQT-SC-104.3: @('decode-data-payload-too-long').")
    (xdoc::li
     "PQT-SC-105.1: @('encode-refuses-error-above-8').")
    (xdoc::li
     "PQT-SC-106.1:
      @(tsee decode) is total, with @('decode-resultp-of-decode').")
    (xdoc::li
     "PQT-SC-107.1:
      @('decode-of-serialize-packet') and @('serialize-packet-of-decode')
      hold for every packet, not only the corpus's;
      @('encode-of-decode') excepts an ERROR with a code above 8,
      and no codec trace has one.")
    (xdoc::li
     "PQT-SC-108.1 and 108.2:
      @('decode-data-block-0') and @('decode-rrq-mode-mail').")
    (xdoc::li
     "PQT-SC-109.1 and the first half of PQT-SC-109.2:
      @('decode-blksize-and-blksize-upper-is-duplicate')
      and @('decode-of-serialize-packet-with-too-many-options').")
    (xdoc::li
     "PQT-SC-110.1 and 110.2:
      @('decode-keminit-bad-length'),
      @('len-of-decoded-adata-payload')
      and @('decode-adata-payload-too-long')."))
   (xdoc::p
    "PQT-SC-102.2 and PQT-SC-106.2, about reads and spans,
     concern the C code; the model reads no memory.
     The other criteria of these requirements are about F1.")))

(local (xdoc::set-default-parents success-criteria))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; PQT-REQ-101: the opcode set.

;; The constant is the value of (decode-error-unknown-opcode),
;; the form in which it appears in goals.

(local
 (defrule decode-options-not-unknown-opcode
   (not (equal '(:unknown-opcode)
               (mv-nth 0 (decode-options octets count seen max-options))))
   :induct (decode-options octets count seen max-options)
   :enable decode-options))

(defrule decode-is-unknown-opcode
  (equal (equal (decode d limits)
                (decode-result-failure (decode-error-unknown-opcode)))
         (and (consp d)
              (consp (cdr d))
              (not (decode-opcode (parse-be16 d)
                                  (codec-limits->pq-enabled limits)))))
  :rule-classes nil
  :enable (decode
           decode-opcode
           decode-request
           decode-oack
           decode-err-packet
           decode-data
           decode-ack
           decode-handshake
           decode-adata
           decode-aack))

(defrule packet-kind-of-decode
  (b* ((result (decode d limits)))
    (implies (decode-result-case result :packet)
             (equal (packet-kind (decode-result-packet->get result))
                    (decode-opcode (parse-be16 d)
                                   (codec-limits->pq-enabled limits)))))
  :enable (decode
           decode-opcode
           decode-request
           decode-oack
           decode-err-packet
           decode-data
           decode-ack
           decode-handshake
           decode-adata
           decode-aack))

;; PQT-SC-101.1: an OACK decodes as an OACK, never as an unknown opcode.

(defrule decode-oack-opcode
  (b* ((result (decode (list* 0 6 rest) limits)))
    (and (not (equal result
                     (decode-result-failure (decode-error-unknown-opcode))))
         (implies (decode-result-case result :packet)
                  (equal (packet-kind (decode-result-packet->get result))
                         :oack))))
  :use ((:instance decode-is-unknown-opcode (d (list* 0 6 rest)))
        (:instance packet-kind-of-decode (d (list* 0 6 rest))))
  :enable decode-opcode
  :disable packet-kind-of-decode)

;; PQT-SC-101.2: opcodes 0 and 7 decode as unknown opcodes.

(defrule decode-opcode-0
  (equal (decode (list* 0 0 rest) limits)
         (decode-result-failure (decode-error-unknown-opcode)))
  :use (:instance decode-is-unknown-opcode (d (list* 0 0 rest)))
  :enable decode-opcode)

(defrule decode-opcode-7
  (equal (decode (list* 0 7 rest) limits)
         (decode-result-failure (decode-error-unknown-opcode)))
  :use (:instance decode-is-unknown-opcode (d (list* 0 7 rest)))
  :enable decode-opcode)

;; PQT-SC-101.3: without the PQ feature, ADATA's opcode is unknown.

(defrule decode-adata-opcode-without-pq
  (implies (not (codec-limits->pq-enabled limits))
           (equal (decode (list* #x41 #x44 rest) limits)
                  (decode-result-failure (decode-error-unknown-opcode))))
  :use (:instance decode-is-unknown-opcode (d (list* #x41 #x44 rest)))
  :enable decode-opcode)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; PQT-SC-104.3: a DATA payload longer than the limit is too long.

(defrule decode-data-payload-too-long
  (implies (< (codec-limits->max-payload limits) (len payload))
           (equal (decode (list* 0 3 block-hi block-lo payload) limits)
                  (decode-result-failure (decode-error-payload-too-long))))
  :enable (decode decode-opcode decode-data))

;; PQT-SC-108.1: DATA block 0 decodes.

(defrule decode-data-block-0
  (implies (<= (len payload) (codec-limits->max-payload limits))
           (equal (decode (list* 0 3 0 0 payload) limits)
                  (decode-result-packet
                   (make-packet-data :block 0 :payload payload))))
  :enable (decode decode-opcode decode-data))

;; PQT-SC-108.2: an RRQ with mode mail decodes.

(defrule decode-rrq-mode-mail
  (equal (decode (append '(0 1)
                         (acl2::string=>nats "firmware.bin") '(0)
                         (acl2::string=>nats "mail") '(0))
                 limits)
         (decode-result-packet
          (make-packet-rrq :filename (acl2::string=>nats "firmware.bin")
                           :mode (acl2::string=>nats "mail")
                           :options nil)))
  :enable (decode decode-opcode decode-request decode-options))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; PQT-SC-109.1: blksize and BLKSIZE in one request are a duplicate.

(defrule decode-blksize-and-blksize-upper-is-duplicate
  (implies (<= 2 (codec-limits->max-options limits))
           (equal (decode (append '(0 1)
                                  (acl2::string=>nats "firmware.bin") '(0)
                                  (acl2::string=>nats "octet") '(0)
                                  (acl2::string=>nats "blksize") '(0)
                                  (acl2::string=>nats "512") '(0)
                                  (acl2::string=>nats "BLKSIZE") '(0)
                                  (acl2::string=>nats "1428") '(0))
                          limits)
                  (decode-result-failure (decode-error-duplicate-option))))
  :enable (decode decode-opcode decode-request decode-options))

;; PQT-SC-109.2: a request with more option pairs than the limit is refused.

(defrule decode-options-of-serialize-options-too-many
  (implies (and (option-list-wfp opts)
                (no-duplicatesp-equal (option-folded-names opts))
                (byte-list-listp seen)
                (not (intersectp-equal (option-folded-names opts) seen))
                (natp count)
                (<= count (nfix max-options))
                (< (nfix max-options) (+ count (len opts))))
           (equal (decode-options (serialize-options opts)
                                  count
                                  seen
                                  max-options)
                  (mv (decode-error-too-many-options) nil)))
  :induct (decode-options-of-serialize-options-induct opts count seen)
  :enable (decode-options
           serialize-options
           serialize-option
           option-list-wfp
           option-wfp
           option-folded-names))

(defrule decode-of-serialize-packet-with-too-many-options
  (implies (and (packet-wfp p)
                (packet-case
                 p
                 :rrq (< (codec-limits->max-options limits) (len p.options))
                 :wrq (< (codec-limits->max-options limits) (len p.options))
                 :oack (< (codec-limits->max-options limits) (len p.options))
                 :otherwise nil))
           (equal (decode (serialize-packet p) limits)
                  (decode-result-failure (decode-error-too-many-options))))
  :enable (decode
           decode-opcode
           decode-request
           decode-oack
           serialize-packet
           packet-wfp
           request-fields-wfp
           options-wfp))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; PQT-SC-110.1: a KEMINIT of any but its fixed length has a bad length.

(defrule decode-keminit-bad-length
  (implies (and (codec-limits->pq-enabled limits)
                (not (equal (len body) (+ *hs-nonce-len* *kem-ct-len*))))
           (equal (decode (list* #x4b #x49 *hs-version* *suite-v1* body)
                          limits)
                  (decode-result-failure (decode-error-bad-length))))
  :enable (decode decode-opcode decode-handshake))

;; PQT-SC-110.2: an ADATA's payload is what lies between the header and the
;; tag, and is checked against the payload limit.

(defrule len-of-decoded-adata-payload
  (b* ((result (decode d limits)))
    (implies (and (decode-result-case result :packet)
                  (packet-case (decode-result-packet->get result) :adata))
             (equal (len (packet-adata->payload
                          (decode-result-packet->get result)))
                    (- (len d) (+ 4 *tag-len*)))))
  :enable (decode
           decode-opcode
           decode-request
           decode-oack
           decode-err-packet
           decode-data
           decode-ack
           decode-handshake
           decode-adata
           decode-aack))

(defrule decode-adata-payload-too-long
  (implies (and (codec-limits->pq-enabled limits)
                (< (codec-limits->max-payload limits)
                   (- (len rest) *tag-len*)))
           (equal (decode (list* #x41 #x44 block-hi block-lo rest) limits)
                  (decode-result-failure (decode-error-payload-too-long))))
  :enable (decode decode-opcode decode-adata))
