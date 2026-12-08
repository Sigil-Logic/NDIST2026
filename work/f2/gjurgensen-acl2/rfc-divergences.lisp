; PQ-TFTP F2 in ACL2: where the codec departs from the RFCs.

(in-package "PQT")

(include-book "criteria")

(local (include-book "library-extensions"))
(local (include-book "kestrel/lists-light/append" :dir :system))
(local (include-book "kestrel/lists-light/len" :dir :system))
(local (include-book "kestrel/typed-lists-light/string-listp" :dir :system))

(local (include-book "std/basic/controlled-configuration" :dir :system))
(local (acl2::controlled-configuration))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defxdoc rfc-divergences
  :parents (f2-codec)
  :short "Where the codec departs from the RFCs, without the ICD saying so."
  :long
  (xdoc::topstring
   (xdoc::p
    "Each theorem below states a behavior of the codec
     that the RFCs the ICD cites do not call for,
     and that no requirement or conformance claim of the ICD states.
     @('rfc-divergences.md'), beside this book, discusses each.")
   (xdoc::ul
    (xdoc::li
     "RFC 2347 says any number of options may be specified,
      and that an option the server does not support
      should not cause an ERROR.
      @('decode-refuses-request-with-more-than-16-options')
      says that no limits the codec allows
      decode a well-formed request with more than 16 options,
      and @('request-with-17-options-is-well-formed') gives one,
      of 114 octets.")
    (xdoc::li
     "RFC 1350 does not say what a receiver does
      with octets after an ACK or an ERROR,
      and RFC 1123 Section 1.2.2 says to be liberal in what one accepts.
      @('decode-of-ack-with-extra-octets')
      and @('decode-of-error-with-extra-octets') say that
      a well-formed ACK or ERROR followed by any octets
      fails to decode."))))

(local (xdoc::set-default-parents rfc-divergences))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; RFC 2347: any number of options.

(defrule decode-refuses-request-with-more-than-16-options
  (implies (and (codec-limits-wfp limits)
                (packet-wfp p)
                (packet-case
                 p
                 :rrq (< *options-cap* (len p.options))
                 :wrq (< *options-cap* (len p.options))
                 :otherwise nil))
           (equal (decode (serialize-packet p) limits)
                  (decode-result-failure (decode-error-too-many-options))))
  :use decode-of-serialize-packet-with-too-many-options
  :enable codec-limits-wfp
  :disable decode-of-serialize-packet-with-too-many-options)

(define options-with-value-1 ((names string-listp))
  :returns (opts option-listp)
  :short "One option for each name, each with the value @('\"1\"')."
  (if (endp names)
      nil
    (cons (make-option :name (acl2::string=>nats (acl2::str-fix (first names)))
                       :value (acl2::string=>nats "1"))
          (options-with-value-1 (rest names)))))

(defconst *request-with-17-options*
  (make-packet-rrq
   :filename (acl2::string=>nats "firmware.bin")
   :mode (acl2::string=>nats "octet")
   :options (options-with-value-1
             '("o1" "o2" "o3" "o4" "o5" "o6" "o7" "o8" "o9"
               "o10" "o11" "o12" "o13" "o14" "o15" "o16" "o17"))))

(defrule request-with-17-options-is-well-formed
  (and (packet-wfp *request-with-17-options*)
       (equal (len (packet-rrq->options *request-with-17-options*)) 17)
       (equal (len (serialize-packet *request-with-17-options*)) 114)))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; RFC 1350 and RFC 1123 Section 1.2.2: extra octets after an ACK or ERROR.

(defrule decode-of-ack-with-extra-octets
  (implies (consp extra)
           (equal (decode (append (serialize-packet
                                   (make-packet-ack :block block))
                                  extra)
                          limits)
                  (decode-result-failure (decode-error-bad-length))))
  :enable (decoder-definitions serialize-packet))

(defrule decode-of-error-with-extra-octets
  (implies (and (zero-freep message)
                (consp extra))
           (equal (decode (append (serialize-packet
                                   (make-packet-error :code code
                                                      :message message))
                                  extra)
                          limits)
                  (decode-result-failure (decode-error-trailing-bytes))))
  :enable (decoder-definitions serialize-packet))
