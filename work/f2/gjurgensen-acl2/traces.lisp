; PQ-TFTP F2 in ACL2: the F2 traces of the corpus, read into ACL2.

(in-package "PQT")

(include-book "types")
(include-book "kestrel/json-parser/parse-json-file" :dir :system)
(include-book "kestrel/utilities/hex-string-to-bytes" :dir :system)
(include-book "kestrel/utilities/messages" :dir :system)
(include-book "kestrel/utilities/strings/strings-codes" :dir :system)
(include-book "std/strings/eqv" :dir :system)
(include-book "std/strings/strprefixp" :dir :system)
(include-book "std/util/error-value-tuples" :dir :system)

(local (include-book "library-extensions"))
(local (include-book "kestrel/alists-light/symbol-alistp" :dir :system))
(local (include-book "kestrel/lists-light/len" :dir :system))
(local (include-book "kestrel/utilities/msgp" :dir :system))

(local (include-book "std/basic/controlled-configuration" :dir :system))
(local (acl2::controlled-configuration))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; Library extensions

(local
 (defrule byte-listp-when-unsigned-byte-listp-8
   (implies (acl2::unsigned-byte-listp 8 x)
            (byte-listp x))
   :induct (len x)
   :enable (byte-listp bytep acl2::unsigned-byte-listp (:induction len))))

(local
 (defrule byte-listp-when-all-unsigned-byte-p-8
   (implies (and (acl2::all-unsigned-byte-p 8 x)
                 (true-listp x))
            (byte-listp x))
   :induct (len x)
   :enable (byte-listp bytep acl2::all-unsigned-byte-p (:induction len))))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defxdoc corpus-traces
  :parents (f2-codec)
  :short "The corpus's F2 traces, read into ACL2."
  :long
  (xdoc::topstring
   (xdoc::p
    "Each F2 trace in @('pq-tftp/traces/corpus/') is read from its JSON file
     when this book is certified,
     and turned into a @(tsee corpus-trace):
     its identifier, its verdict, the criteria it witnesses,
     and its steps, each an input and the output it expects.
     The format is @('pqt-trace/1'), as @('pq-tftp/traces/README.md')
     describes it.")
   (xdoc::p
    "Reading is strict.
     A field this reader does not know,
     a field that does not belong to a packet's opcode,
     or a value of the wrong shape
     stops certification with an error,
     so that no trace is read as something other than what it says.
     The F2 traces write every octet string as @('\"hex:...\"');
     the symbolic and unconstrained forms of the format
     are not read here.")))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(fty::defprod expected-packet
  :parents (corpus-traces)
  :short "A packet a trace names, and which of its fields the trace names."
  :long
  (xdoc::topstring
   (xdoc::p
    "A field the trace omits is unconstrained in an expected output,
     and holds its zero value (an empty string or 0) in the packet."))
  ((packet packet)
   (named acl2::symbol-list))
  :pred expected-packetp)

(fty::defoption expected-packet-option
  expected-packet
  :parents (corpus-traces)
  :pred expected-packet-optionp)

(fty::deftagsum expected-decode
  :parents (corpus-traces)
  :short "What a decode step expects:
          a packet, which the trace may leave unnamed,
          or a failure."
  (:packet ((packet? expected-packet-option)))
  (:failure ((reason decode-error)))
  :pred expected-decodep)

(fty::deftagsum expected-encode
  :parents (corpus-traces)
  :short "What an encode step expects: a datagram, or a refusal."
  (:datagram ((octets byte-list)))
  (:refused ())
  :pred expected-encodep)

(fty::deftagsum trace-step
  :parents (corpus-traces)
  :short "One step of an F2 trace: an input and the output it expects."
  (:decode ((datagram byte-list)
            (limits codec-limits)
            (expect expected-decode)))
  (:encode ((packet packet)
            (expect expected-encode)))
  :pred trace-stepp)

(fty::deflist trace-step-list
  :elt-type trace-step
  :true-listp t
  :elementp-of-nil nil
  :pred trace-step-listp)

(fty::defprod corpus-trace
  :parents (corpus-traces)
  :short "An F2 trace of the corpus."
  :long
  (xdoc::topstring
   (xdoc::p
    "@('accept') is true for a trace whose verdict is @('accept'):
     a conforming codec produces exactly its outputs.
     It is false for @('reject'):
     at some step, a conforming codec's output differs."))
  ((id string)
   (accept bool)
   (witnesses str::string-list)
   (steps trace-step-list))
  :pred corpus-tracep)

(fty::deflist corpus-trace-list
  :elt-type corpus-trace
  :true-listp t
  :elementp-of-nil nil
  :pred corpus-trace-listp)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(define decode-error-from-name ((name stringp))
  :returns (reason? maybe-decode-errorp)
  :parents (corpus-traces)
  :short "The decode error a trace names,
          by its @('pqt_decode_error') name without the @('PQT_DEC_') prefix,
          or @('nil') for any other name."
  (b* ((name (acl2::str-fix name)))
    (cond ((equal name "EMPTY") (decode-error-empty))
          ((equal name "SHORT_HEADER") (decode-error-short-header))
          ((equal name "UNKNOWN_OPCODE") (decode-error-unknown-opcode))
          ((equal name "REQUEST_TOO_LONG") (decode-error-request-too-long))
          ((equal name "UNTERMINATED_FILENAME")
           (decode-error-unterminated-filename))
          ((equal name "EMPTY_FILENAME") (decode-error-empty-filename))
          ((equal name "UNTERMINATED_MODE") (decode-error-unterminated-mode))
          ((equal name "INCOMPLETE_OPTION") (decode-error-incomplete-option))
          ((equal name "EMPTY_OPTION_NAME") (decode-error-empty-option-name))
          ((equal name "DUPLICATE_OPTION") (decode-error-duplicate-option))
          ((equal name "TOO_MANY_OPTIONS") (decode-error-too-many-options))
          ((equal name "PAYLOAD_TOO_LONG") (decode-error-payload-too-long))
          ((equal name "BAD_LENGTH") (decode-error-bad-length))
          ((equal name "UNTERMINATED_MESSAGE")
           (decode-error-unterminated-message))
          ((equal name "TRAILING_BYTES") (decode-error-trailing-bytes))
          ((equal name "BAD_HS_VERSION") (decode-error-bad-hs-version))
          ((equal name "EMPTY_OACK") (decode-error-empty-oack))
          (t nil))))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; Reading JSON values.

(define json-lookup ((key stringp) obj)
  :parents (corpus-traces)
  :short "The value of a key in a JSON object,
          or @(':not-found') if it has none or is not an object."
  (b* ((key (acl2::str-fix key)))
    (if (acl2::parsed-json-objectp obj)
        (acl2::parsed-json-object-lookup key obj)
      :not-found)))

(define json-keys (obj)
  :returns (keys string-listp)
  :parents (corpus-traces)
  :short "The keys of a JSON object, or none if it is not an object."
  (if (acl2::parsed-json-objectp obj)
      (acl2::parsed-json-object-keys obj)
    nil))

(define json-array-values (val)
  :returns (vals true-listp)
  :parents (corpus-traces)
  :short "The elements of a JSON array, or none if it is not an array."
  (if (acl2::parsed-json-arrayp val)
      (acl2::parsed-json-array->values val)
    nil))

(define check-json-keys ((what stringp) obj (allowed string-listp))
  :returns (erp maybe-msgp)
  :parents (corpus-traces)
  :short "Fail if a JSON object has a key outside @('allowed')."
  (b* ((what (acl2::str-fix what))
       (allowed (str::string-list-fix allowed))
       (extra (set-difference-equal (json-keys obj) allowed)))
    (if (consp extra)
        (msg "~s0 has fields this reader does not know: ~x1." what extra)
      nil)))

(define ascii-octets ((s stringp))
  :returns (octets byte-listp)
  :parents (corpus-traces)
  :short "The octets of a string's characters."
  (acl2::string=>nats (acl2::str-fix s)))

(define json-octets (val)
  :returns (mv (erp maybe-msgp)
               (octets byte-listp))
  :parents (corpus-traces)
  :short "The octets a JSON value written @('\"hex:...\"') stands for."
  (b* (((reterr) nil)
       ((unless (and (stringp val)
                     (str::strprefixp "hex:" val)))
        (reterr (msg "~x0 is not an octet string written \"hex:...\"." val)))
       ((mv erp octets)
        (acl2::hex-string-to-bytes (subseq val 4 nil)))
       ((when erp)
        (reterr (msg "~x0 is not valid hexadecimal: ~x1." val erp))))
    (retok octets))
  :guard-hints (("Goal" :in-theory (enable length))))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; Reading a field of a JSON object.  Each reader returns the field's value,
;; or its zero value if the object omits it, and whether the object names it.

(define read-u8-field ((key stringp) obj)
  :returns (mv (erp maybe-msgp)
               (val ubyte8p)
               (namedp booleanp))
  :parents (corpus-traces)
  (b* ((key (acl2::str-fix key))
       ((reterr) 0 nil)
       (val (json-lookup key obj))
       ((when (eq val :not-found)) (retok 0 nil))
       ((unless (ubyte8p val))
        (reterr (msg "Field ~s0 is not an 8-bit integer: ~x1." key val))))
    (retok val t)))

(define read-u16-field ((key stringp) obj)
  :returns (mv (erp maybe-msgp)
               (val ubyte16p)
               (namedp booleanp))
  :parents (corpus-traces)
  (b* ((key (acl2::str-fix key))
       ((reterr) 0 nil)
       (val (json-lookup key obj))
       ((when (eq val :not-found)) (retok 0 nil))
       ((unless (ubyte16p val))
        (reterr (msg "Field ~s0 is not a 16-bit integer: ~x1." key val))))
    (retok val t)))

(define read-flag-field ((key stringp) obj)
  :returns (mv (erp maybe-msgp)
               (val booleanp)
               (namedp booleanp))
  :parents (corpus-traces)
  :short "Read a flag, written 0 or 1."
  (b* ((key (acl2::str-fix key))
       ((reterr) nil nil)
       (val (json-lookup key obj))
       ((when (eq val :not-found)) (retok nil nil))
       ((unless (member-equal val '(0 1)))
        (reterr (msg "Field ~s0 is not a flag, 0 or 1: ~x1." key val))))
    (retok (equal val 1) t)))

(define read-ascii-field ((key stringp) obj)
  :returns (mv (erp maybe-msgp)
               (val byte-listp)
               (namedp booleanp))
  :parents (corpus-traces)
  :short "Read a string field, as the octets of its characters."
  (b* ((key (acl2::str-fix key))
       ((reterr) nil nil)
       (val (json-lookup key obj))
       ((when (eq val :not-found)) (retok nil nil))
       ((unless (stringp val))
        (reterr (msg "Field ~s0 is not a string: ~x1." key val))))
    (retok (ascii-octets val) t)))

(define read-octets-field ((key stringp) obj)
  :returns (mv (erp maybe-msgp)
               (val byte-listp)
               (namedp booleanp))
  :parents (corpus-traces)
  (b* ((key (acl2::str-fix key))
       ((reterr) nil nil)
       (val (json-lookup key obj))
       ((when (eq val :not-found)) (retok nil nil))
       ((erp octets) (json-octets val)))
    (retok octets t)))

(define json-option (val)
  :returns (mv (erp maybe-msgp)
               (opt optionp))
  :parents (corpus-traces)
  :short "Read an option, written as a pair of strings."
  (b* (((reterr) (make-option))
       (pair (json-array-values val))
       ((unless (and (acl2::parsed-json-arrayp val)
                     (equal (len pair) 2)
                     (stringp (first pair))
                     (stringp (second pair))))
        (reterr (msg "~x0 is not an option, a pair of strings." val))))
    (retok (make-option :name (ascii-octets (first pair))
                        :value (ascii-octets (second pair))))))

(define json-options ((vals true-listp))
  :returns (mv (erp maybe-msgp)
               (opts option-listp))
  :parents (corpus-traces)
  (b* (((reterr) nil)
       ((when (endp vals)) (retok nil))
       ((erp opt) (json-option (first vals)))
       ((erp opts) (json-options (rest vals))))
    (retok (cons opt opts))))

(define read-options-field ((key stringp) obj)
  :returns (mv (erp maybe-msgp)
               (val option-listp)
               (namedp booleanp))
  :parents (corpus-traces)
  (b* ((key (acl2::str-fix key))
       ((reterr) nil nil)
       (val (json-lookup key obj))
       ((when (eq val :not-found)) (retok nil nil))
       ((unless (acl2::parsed-json-arrayp val))
        (reterr (msg "Field ~s0 is not an array: ~x1." key val)))
       ((erp opts) (json-options (json-array-values val))))
    (retok opts t)))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(define packet-kind-fields ((kind symbolp))
  :returns (fields symbol-listp)
  :parents (corpus-traces)
  :short "The fields of each kind of packet, as the trace format names them."
  (case (acl2::symbol-fix kind)
    (:rrq '(filename mode options))
    (:wrq '(filename mode options))
    (:data '(block payload))
    (:ack '(block))
    (:error '(code message))
    (:oack '(options))
    (:keminit '(version suite nonce ct))
    (:kemreply '(version suite sid confirm))
    (:adata '(block payload tag))
    (:aack '(block tag))
    (t nil)))

(define named-fields ((flags symbol-alistp))
  :returns (named symbol-listp :hyp :guard)
  :parents (corpus-traces)
  :short "The fields whose flag is set, in order."
  (cond ((endp flags) nil)
        ((cdr (first flags))
         (cons (car (first flags))
               (named-fields (rest flags))))
        (t (named-fields (rest flags)))))

(define json-packet (obj)
  :returns (mv (erp maybe-msgp)
               (exp expected-packetp))
  :parents (corpus-traces)
  :short "Read a packet, and which of its fields the trace names."
  :long
  (xdoc::topstring
   (xdoc::p
    "Every field the object names is read,
     and must belong to the packet's opcode."))
  (b* (((reterr) (make-expected-packet :packet (packet-ack 0) :named nil))
       ((unless (acl2::parsed-json-objectp obj))
        (reterr (msg "~x0 is not a packet object." obj)))
       (erp (check-json-keys
             "A packet" obj
             '("op" "filename" "mode" "options" "block" "payload" "code"
               "message" "version" "suite" "nonce" "ct" "sid" "confirm" "tag")))
       ((when erp) (reterr erp))
       (op (json-lookup "op" obj))
       ((erp filename filename?) (read-ascii-field "filename" obj))
       ((erp mode mode?) (read-ascii-field "mode" obj))
       ((erp options options?) (read-options-field "options" obj))
       ((erp block block?) (read-u16-field "block" obj))
       ((erp payload payload?) (read-octets-field "payload" obj))
       ((erp code code?) (read-u16-field "code" obj))
       ((erp message message?) (read-ascii-field "message" obj))
       ((erp version version?) (read-u8-field "version" obj))
       ((erp suite suite?) (read-u8-field "suite" obj))
       ((erp nonce nonce?) (read-octets-field "nonce" obj))
       ((erp ct ct?) (read-octets-field "ct" obj))
       ((erp sid sid?) (read-octets-field "sid" obj))
       ((erp confirm confirm?) (read-octets-field "confirm" obj))
       ((erp tag tag?) (read-octets-field "tag" obj))
       (named (named-fields
               (list (cons 'filename filename?) (cons 'mode mode?)
                     (cons 'options options?) (cons 'block block?)
                     (cons 'payload payload?) (cons 'code code?)
                     (cons 'message message?) (cons 'version version?)
                     (cons 'suite suite?) (cons 'nonce nonce?) (cons 'ct ct?)
                     (cons 'sid sid?) (cons 'confirm confirm?)
                     (cons 'tag tag?))))
       (packet
        (cond
         ((equal op "RRQ")
          (make-packet-rrq :filename filename :mode mode :options options))
         ((equal op "WRQ")
          (make-packet-wrq :filename filename :mode mode :options options))
         ((equal op "DATA")
          (make-packet-data :block block :payload payload))
         ((equal op "ACK")
          (make-packet-ack :block block))
         ((equal op "ERROR")
          (make-packet-error :code code :message message))
         ((equal op "OACK")
          (make-packet-oack :options options))
         ((equal op "KEMINIT")
          (make-packet-keminit :version version :suite suite
                               :nonce nonce :ct ct))
         ((equal op "KEMREPLY")
          (make-packet-kemreply :version version :suite suite
                                :sid sid :confirm confirm))
         ((equal op "ADATA")
          (make-packet-adata :block block :payload payload :tag tag))
         ((equal op "AACK")
          (make-packet-aack :block block :tag tag))
         (t nil)))
       ((unless packet)
        (reterr (msg "~x0 is not an opcode." op)))
       (fields (packet-kind-fields (packet-kind packet)))
       ((unless (subsetp-eq named fields))
        (reterr (msg "A ~s0 packet has no fields ~x1."
                     op (set-difference-eq named fields)))))
    (retok (make-expected-packet :packet packet :named named))))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(define json-limits (obj)
  :returns (mv (erp maybe-msgp)
               (limits codec-limitsp))
  :parents (corpus-traces)
  :short "Read a decode step's limits; all three fields are required."
  (b* (((reterr) (make-codec-limits :max-payload 0 :max-options 0))
       (erp (check-json-keys "limits" obj
                             '("max_payload" "max_options" "pq_enabled")))
       ((when erp) (reterr erp))
       ((erp max-payload max-payload?) (read-u16-field "max_payload" obj))
       ((erp max-options max-options?) (read-u16-field "max_options" obj))
       ((erp pq-enabled pq-enabled?) (read-flag-field "pq_enabled" obj))
       ((unless (and max-payload? max-options? pq-enabled?))
        (reterr (msg "The limits ~x0 lack a field." obj))))
    (retok (make-codec-limits :max-payload max-payload
                              :max-options max-options
                              :pq-enabled pq-enabled))))

(define json-step-status (step)
  :returns (status stringp)
  :parents (corpus-traces)
  :short "A step's status, @('\"OK\"') when it names none."
  (b* ((status (json-lookup "status" step)))
    (if (stringp status) status "OK")))

(define json-decode-step (step)
  :returns (mv (erp maybe-msgp)
               (tstep trace-stepp))
  :parents (corpus-traces)
  (b* (((reterr) (trace-step-encode (packet-ack 0) (expected-encode-refused)))
       (erp (check-json-keys "A step" step '("in" "out" "status" "note")))
       ((when erp) (reterr erp))
       ((unless (equal (json-step-status step) "OK"))
        (reterr (msg "A decode step's status is always OK: ~x0." step)))
       (in (json-lookup "in" step))
       (out (json-lookup "out" step))
       (erp (check-json-keys "A decode input" in '("datagram" "limits")))
       ((when erp) (reterr erp))
       (erp (check-json-keys "A decode output" out '("error" "packet")))
       ((when erp) (reterr erp))
       ((erp datagram) (json-octets (json-lookup "datagram" in)))
       ((erp limits) (json-limits (json-lookup "limits" in)))
       (error-name (json-lookup "error" out))
       (packet-json (json-lookup "packet" out))
       ((erp expect)
        (b* (((reterr) (expected-decode-packet nil))
             ((when (equal error-name "OK"))
              (if (eq packet-json :not-found)
                  (retok (expected-decode-packet nil))
                (b* (((erp exp) (json-packet packet-json)))
                  (retok (expected-decode-packet exp)))))
             (reason (and (stringp error-name)
                          (decode-error-from-name error-name)))
             ((unless reason)
              (reterr (msg "~x0 is not a decode error." error-name)))
             ((unless (eq packet-json :not-found))
              (reterr (msg "A failed decode has no packet: ~x0." out))))
          (retok (expected-decode-failure reason)))))
    (retok (make-trace-step-decode :datagram datagram
                                   :limits limits
                                   :expect expect))))

(define json-encode-step (step)
  :returns (mv (erp maybe-msgp)
               (tstep trace-stepp))
  :parents (corpus-traces)
  :short "Read an encode step, whose input packet names every field."
  (b* (((reterr) (trace-step-encode (packet-ack 0) (expected-encode-refused)))
       (erp (check-json-keys "A step" step '("in" "out" "status" "note")))
       ((when erp) (reterr erp))
       (status (json-step-status step))
       (in (json-lookup "in" step))
       (out (json-lookup "out" step))
       (erp (check-json-keys "An encode input" in '("packet")))
       ((when erp) (reterr erp))
       (erp (check-json-keys "An encode output" out '("datagram")))
       ((when erp) (reterr erp))
       ((erp exp) (json-packet (json-lookup "packet" in)))
       (packet (expected-packet->packet exp))
       (named (expected-packet->named exp))
       ((unless (subsetp-eq (packet-kind-fields (packet-kind packet)) named))
        (reterr (msg "An encode input names every field of its packet: ~x0."
                     in)))
       ((erp expect)
        (b* (((reterr) (expected-encode-refused))
             ((when (equal status "E_INVALID_ARGUMENT"))
              (if (equal (json-keys out) nil)
                  (retok (expected-encode-refused))
                (reterr (msg "A refused encode has no output: ~x0." out))))
             ((unless (equal status "OK"))
              (reterr (msg "~x0 is not an encode status." status)))
             ((erp octets) (json-octets (json-lookup "datagram" out))))
          (retok (expected-encode-datagram octets)))))
    (retok (make-trace-step-encode :packet packet :expect expect))))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(define json-steps ((subject stringp) (vals true-listp))
  :returns (mv (erp maybe-msgp)
               (steps trace-step-listp))
  :parents (corpus-traces)
  (b* (((reterr) nil)
       ((when (endp vals)) (retok nil))
       ((erp tstep) (if (equal (acl2::str-fix subject) "decode")
                        (json-decode-step (first vals))
                      (json-encode-step (first vals))))
       ((erp steps) (json-steps subject (rest vals))))
    (retok (cons tstep steps))))

(define json-trace (obj)
  :returns (mv (erp maybe-msgp)
               (tr corpus-tracep))
  :parents (corpus-traces)
  :short "Read an F2 trace."
  (b* (((reterr) (make-corpus-trace :id ""))
       (erp (check-json-keys "A trace" obj
                             '("format" "id" "title" "part" "subject"
                               "verdict" "witnesses" "description" "steps")))
       ((when erp) (reterr erp))
       (id (json-lookup "id" obj))
       ((unless (stringp id))
        (reterr (msg "A trace's id is not a string: ~x0." id)))
       ((unless (equal (json-lookup "format" obj) "pqt-trace/1"))
        (reterr (msg "~s0 is not in the format pqt-trace/1." id)))
       ((unless (equal (json-lookup "part" obj) "F2"))
        (reterr (msg "~s0 is not an F2 trace." id)))
       (subject (json-lookup "subject" obj))
       ((unless (member-equal subject '("decode" "encode")))
        (reterr (msg "~s0 has subject ~x1, not decode or encode." id subject)))
       (verdict (json-lookup "verdict" obj))
       ((unless (member-equal verdict '("accept" "reject")))
        (reterr (msg "~s0 has verdict ~x1, not accept or reject." id verdict)))
       (witnesses (json-array-values (json-lookup "witnesses" obj)))
       ((unless (and (consp witnesses) (string-listp witnesses)))
        (reterr (msg "~s0 witnesses no criteria." id)))
       (step-vals (json-array-values (json-lookup "steps" obj)))
       ((unless (consp step-vals))
        (reterr (msg "~s0 has no steps." id)))
       ((mv erp steps) (json-steps subject step-vals))
       ((when erp) (reterr (msg "In ~s0: ~@1" id erp))))
    (retok (make-corpus-trace :id id
                              :accept (equal verdict "accept")
                              :witnesses witnesses
                              :steps steps))))

(define json-traces ((objs true-listp))
  :returns (mv (erp maybe-msgp)
               (traces corpus-trace-listp))
  :parents (corpus-traces)
  (b* (((reterr) nil)
       ((when (endp objs)) (retok nil))
       ((erp tr) (json-trace (first objs)))
       ((erp traces) (json-traces (rest objs))))
    (retok (cons tr traces))))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; The trace files, read when this book is certified.

(acl2::defconst-from-json-file *json-f2-001* "../../../pq-tftp/traces/corpus/pqt-tr-f2-001.json")
(acl2::defconst-from-json-file *json-f2-002* "../../../pq-tftp/traces/corpus/pqt-tr-f2-002.json")
(acl2::defconst-from-json-file *json-f2-003* "../../../pq-tftp/traces/corpus/pqt-tr-f2-003.json")
(acl2::defconst-from-json-file *json-f2-004* "../../../pq-tftp/traces/corpus/pqt-tr-f2-004.json")
(acl2::defconst-from-json-file *json-f2-005* "../../../pq-tftp/traces/corpus/pqt-tr-f2-005.json")
(acl2::defconst-from-json-file *json-f2-006* "../../../pq-tftp/traces/corpus/pqt-tr-f2-006.json")
(acl2::defconst-from-json-file *json-f2-007* "../../../pq-tftp/traces/corpus/pqt-tr-f2-007.json")
(acl2::defconst-from-json-file *json-f2-008* "../../../pq-tftp/traces/corpus/pqt-tr-f2-008.json")
(acl2::defconst-from-json-file *json-f2-009* "../../../pq-tftp/traces/corpus/pqt-tr-f2-009.json")
(acl2::defconst-from-json-file *json-f2-010* "../../../pq-tftp/traces/corpus/pqt-tr-f2-010.json")
(acl2::defconst-from-json-file *json-f2-011* "../../../pq-tftp/traces/corpus/pqt-tr-f2-011.json")
(acl2::defconst-from-json-file *json-f2-012* "../../../pq-tftp/traces/corpus/pqt-tr-f2-012.json")
(acl2::defconst-from-json-file *json-f2-013* "../../../pq-tftp/traces/corpus/pqt-tr-f2-013.json")

(defconst *f2-traces*
  (b* (((mv erp traces)
        (json-traces (list *json-f2-001* *json-f2-002* *json-f2-003*
                           *json-f2-004* *json-f2-005* *json-f2-006*
                           *json-f2-007* *json-f2-008* *json-f2-009*
                           *json-f2-010* *json-f2-011* *json-f2-012*
                           *json-f2-013*))))
    (if erp
        (er hard? '*f2-traces* "~@0" erp)
      traces)))

(assert-event (and (corpus-trace-listp *f2-traces*)
                   (equal (len *f2-traces*) 13)))
