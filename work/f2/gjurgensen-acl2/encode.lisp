; PQ-TFTP F2 in ACL2: the encoder.

(in-package "PQT")

(include-book "wellformed")
(include-book "kestrel/utilities/messages" :dir :system)
(include-book "std/util/error-value-tuples" :dir :system)

(local (include-book "library-extensions"))
(local (include-book "kestrel/utilities/msgp" :dir :system))

(local (include-book "std/basic/controlled-configuration" :dir :system))
(local (acl2::controlled-configuration))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(define encode ((p packetp))
  :returns (mv (erp maybe-msgp)
               (octets byte-listp))
  :parents (f2-codec)
  :short "Encode a packet, as @('pqt_encode') does (D-F2-4)."
  :long
  (xdoc::topstring
   (xdoc::p
    "A packet the encoder accepts (@(tsee packet-encodablep))
     is laid out by @(tsee serialize-packet).
     Any other is refused, with no octets:
     @('pqt_encode') returns @('PQT_E_INVALID_ARGUMENT')
     and sets @('out->len') to 0."))
  (b* (((reterr) nil)
       ((unless (packet-encodablep p))
        (reterr (msg "The encoder refuses ~x0 (D-F2-4)." (packet-fix p)))))
    (retok (serialize-packet p))))
