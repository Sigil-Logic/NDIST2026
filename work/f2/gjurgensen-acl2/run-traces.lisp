; PQ-TFTP F2 in ACL2: the codec run against the corpus's F2 traces.

(in-package "PQT")

(include-book "decode")
(include-book "encode")
(include-book "traces")

(local (include-book "kestrel/alists-light/alistp" :dir :system))

(local (include-book "std/basic/controlled-configuration" :dir :system))
(local (acl2::controlled-configuration))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defxdoc running-traces
  :parents (f2-codec)
  :short "Running the codec on the F2 traces, and judging each trace."
  :long
  (xdoc::topstring
   (xdoc::p
    "Each step's input is given to the codec,
     and what it returns is compared with the output the step expects,
     as @('pq-tftp/traces/README.md') says under \"Matching\".
     A trace whose verdict is @('accept') passes
     when every step's output matches;
     one whose verdict is @('reject') passes
     when some step's output does not.")))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(define packet-field-alist ((p packetp))
  :returns (fields alistp)
  :parents (running-traces)
  :short "A packet's fields, by the names @(tsee packet-kind-fields) gives."
  (packet-case
   p
   :rrq (list (cons 'filename p.filename)
              (cons 'mode p.mode)
              (cons 'options p.options))
   :wrq (list (cons 'filename p.filename)
              (cons 'mode p.mode)
              (cons 'options p.options))
   :data (list (cons 'block p.block)
               (cons 'payload p.payload))
   :ack (list (cons 'block p.block))
   :error (list (cons 'code p.code)
                (cons 'message p.message))
   :oack (list (cons 'options p.options))
   :keminit (list (cons 'version p.version)
                  (cons 'suite p.suite)
                  (cons 'nonce p.nonce)
                  (cons 'ct p.ct))
   :kemreply (list (cons 'version p.version)
                   (cons 'suite p.suite)
                   (cons 'sid p.sid)
                   (cons 'confirm p.confirm))
   :adata (list (cons 'block p.block)
                (cons 'payload p.payload)
                (cons 'tag p.tag))
   :aack (list (cons 'block p.block)
               (cons 'tag p.tag))))

(define fields-matchp ((names symbol-listp) (actual alistp) (expected alistp))
  :returns (yes/no booleanp)
  :parents (running-traces)
  :short "Whether two packets agree on the named fields."
  (or (endp names)
      (b* ((name (acl2::symbol-fix (first names))))
        (and (equal (cdr (assoc-eq name actual))
                    (cdr (assoc-eq name expected)))
             (fields-matchp (rest names) actual expected)))))

(define expected-packet-matchp ((actual packetp) (exp expected-packetp))
  :returns (yes/no booleanp)
  :parents (running-traces)
  :short "Whether a packet matches the packet a trace expects:
          the same opcode, and the same value in every field the trace names."
  (b* (((expected-packet exp) exp))
    (and (equal (packet-kind actual) (packet-kind exp.packet))
         (fields-matchp exp.named
                        (packet-field-alist actual)
                        (packet-field-alist exp.packet)))))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(define decode-step-matchp ((datagram byte-listp)
                            (limits codec-limitsp)
                            (expect expected-decodep))
  :returns (yes/no booleanp)
  :parents (running-traces)
  :short "Whether decoding a datagram gives the output a decode step expects."
  :long
  (xdoc::topstring
   (xdoc::p
    "A step that expects a packet without naming it
     matches any packet."))
  (b* ((result (decode datagram limits)))
    (expected-decode-case
     expect
     :packet (decode-result-case
              result
              :packet (or (not expect.packet?)
                          (expected-packet-matchp result.get expect.packet?))
              :failure nil)
     :failure (decode-result-case
               result
               :packet nil
               :failure (equal result.reason expect.reason)))))

(define encode-step-matchp ((p packetp) (expect expected-encodep))
  :returns (yes/no booleanp)
  :parents (running-traces)
  :short "Whether encoding a packet gives the output an encode step expects."
  (b* (((mv erp octets) (encode p)))
    (expected-encode-case
     expect
     :datagram (and (not erp)
                    (equal octets expect.octets))
     :refused (and erp t))))

(define run-step ((tstep trace-stepp))
  :returns (result symbolp)
  :parents (running-traces)
  :short "Run one step: @(':match') or @(':mismatch')."
  (trace-step-case
   tstep
   :decode (if (decode-step-matchp tstep.datagram tstep.limits tstep.expect)
               :match
             :mismatch)
   :encode (if (encode-step-matchp tstep.packet tstep.expect)
               :match
             :mismatch)))

(define run-steps ((steps trace-step-listp))
  :returns (results symbol-listp)
  :parents (running-traces)
  (if (endp steps)
      nil
    (cons (run-step (first steps))
          (run-steps (rest steps)))))

(define judge-trace ((tr corpus-tracep))
  :returns (judgment symbolp)
  :parents (running-traces)
  :short "Judge a trace: @(':pass') or @(':fail')."
  (b* (((corpus-trace tr) tr)
       (results (run-steps tr.steps))
       (some-mismatch (member-eq :mismatch results)))
    (if (if tr.accept (not some-mismatch) some-mismatch)
        :pass
      :fail)))

(define judge-traces ((trs corpus-trace-listp))
  :returns (judgments alistp)
  :parents (running-traces)
  :short "Each trace's identifier, paired with its judgment."
  (if (endp trs)
      nil
    (acons (corpus-trace->id (first trs))
           (judge-trace (first trs))
           (judge-traces (rest trs))))
  :verify-guards :after-returns)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defconst *f2-judgments*
  (judge-traces *f2-traces*))

(assert-event
 (and (equal (len *f2-judgments*) 13)
      (equal (remove-duplicates-eq (strip-cdrs *f2-judgments*)) '(:pass))))

;; Each reject trace is one decode step,
;; and the decoder gives the output that step's note calls correct.

(define first-decode-of-trace ((id stringp) (trs corpus-trace-listp))
  :returns (result? (or (null result?) (decode-resultp result?)))
  :parents (running-traces)
  :short "Decode the first step's datagram of the trace with an identifier,
          or @('nil') if there is no such trace
          or its first step is not a decode step."
  (b* (((when (endp trs)) nil)
       (tr (first trs))
       ((unless (equal (corpus-trace->id tr) (acl2::str-fix id)))
        (first-decode-of-trace id (rest trs)))
       (steps (corpus-trace->steps tr))
       ((when (endp steps)) nil)
       (tstep (first steps)))
    (trace-step-case
     tstep
     :decode (decode tstep.datagram tstep.limits)
     :encode nil)))

(assert-event
 (equal (first-decode-of-trace "PQT-TR-F2-011" *f2-traces*)
        (decode-result-failure (decode-error-incomplete-option))))

(assert-event
 (equal (first-decode-of-trace "PQT-TR-F2-012" *f2-traces*)
        (decode-result-failure (decode-error-too-many-options))))

(assert-event
 (equal (first-decode-of-trace "PQT-TR-F2-013" *f2-traces*)
        (decode-result-packet
         (make-packet-oack
          :options (list (make-option :name (acl2::string=>nats "blksize")
                                      :value (acl2::string=>nats "1428")))))))
