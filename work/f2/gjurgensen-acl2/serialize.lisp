; PQ-TFTP F2 in ACL2: the wire formats.

(in-package "PQT")

(include-book "types")
(include-book "kestrel/utilities/bytes-as-digits" :dir :system)

(local (include-book "kestrel/bv/unsigned-byte-p" :dir :system))

(local (include-book "std/basic/controlled-configuration" :dir :system))
(local (acl2::controlled-configuration))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; Library extensions

(defruled bytep-when-ubyte8p
  (implies (ubyte8p x)
           (bytep x))
  :enable (ubyte8p bytep))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defxdoc serialization
  :parents (f2-codec)
  :short "The octets of a packet, as the wire formats lay them out."
  :long
  (xdoc::topstring
   (xdoc::p
    "@(tsee serialize-packet) writes each field of a packet
     where 06-design.md D-F2-1 and D-F2-2 put it,
     whatever the field holds.
     It checks nothing:
     a packet that is not well formed
     (see @(see well-formedness))
     is laid out all the same,
     and its octets may decode to another packet or to none.
     The encoder of D-F2-4 is this function
     restricted to the packets it accepts.")))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defconst *opcode-rrq* 1)
(defconst *opcode-wrq* 2)
(defconst *opcode-data* 3)
(defconst *opcode-ack* 4)
(defconst *opcode-error* 5)
(defconst *opcode-oack* 6)
(defconst *opcode-keminit* #x4b49)
(defconst *opcode-kemreply* #x4b52)
(defconst *opcode-adata* #x4144)
(defconst *opcode-aack* #x4141)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(define serialize-be16 ((n ubyte16p))
  :returns (octets byte-listp)
  :parents (serialization)
  :short "The two octets of a 16-bit integer, most significant first
          (D-F2-1: integers are big-endian)."
  (nat=>bebytes 2 (ubyte16-fix n))
  :guard-hints (("Goal" :in-theory (enable ubyte16p))))

(define serialize-zstring ((s byte-listp))
  :returns (octets byte-listp)
  :parents (serialization)
  :short "A string's octets followed by a terminating zero octet
          (RFC 1350 Section 5)."
  (append (byte-list-fix s) (list 0)))

(define serialize-option ((opt optionp))
  :returns (octets byte-listp)
  :parents (serialization)
  :short "An option's name and value, each zero-terminated (RFC 2347)."
  (b* (((option opt) opt))
    (append (serialize-zstring opt.name)
            (serialize-zstring opt.value))))

(define serialize-options ((opts option-listp))
  :returns (octets byte-listp)
  :parents (serialization)
  :short "Options, one after another, in list order."
  (if (endp opts)
      nil
    (append (serialize-option (first opts))
            (serialize-options (rest opts)))))

(define serialize-packet ((p packetp))
  :returns (octets byte-listp
                   :hints (("Goal" :in-theory (enable bytep-when-ubyte8p))))
  :parents (serialization)
  :short "A packet's octets, laid out as D-F2-1 and D-F2-2 say."
  (packet-case
   p
   :rrq (append (serialize-be16 *opcode-rrq*)
                (serialize-zstring p.filename)
                (serialize-zstring p.mode)
                (serialize-options p.options))
   :wrq (append (serialize-be16 *opcode-wrq*)
                (serialize-zstring p.filename)
                (serialize-zstring p.mode)
                (serialize-options p.options))
   :data (append (serialize-be16 *opcode-data*)
                 (serialize-be16 p.block)
                 p.payload)
   :ack (append (serialize-be16 *opcode-ack*)
                (serialize-be16 p.block))
   :error (append (serialize-be16 *opcode-error*)
                  (serialize-be16 p.code)
                  (serialize-zstring p.message))
   :oack (append (serialize-be16 *opcode-oack*)
                 (serialize-options p.options))
   :keminit (append (serialize-be16 *opcode-keminit*)
                    (list p.version p.suite)
                    p.nonce
                    p.ct)
   :kemreply (append (serialize-be16 *opcode-kemreply*)
                     (list p.version p.suite)
                     p.sid
                     p.confirm)
   :adata (append (serialize-be16 *opcode-adata*)
                  (serialize-be16 p.block)
                  p.payload
                  p.tag)
   :aack (append (serialize-be16 *opcode-aack*)
                 (serialize-be16 p.block)
                 p.tag)))
