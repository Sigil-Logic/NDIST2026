; PQ-TFTP F2 in ACL2: lemmas about library functions.

; These lemmas are about functions of the ACL2 libraries, not of the codec.
; They are candidates for moving into the libraries.
; The codec's books include this book locally.

(in-package "PQT")

(include-book "kestrel/bv-lists/all-unsigned-byte-p" :dir :system)
(include-book "kestrel/fty/byte-list" :dir :system)
(include-book "std/typed-lists/unsigned-byte-listp" :dir :system)
(include-book "std/util/defrule" :dir :system)

(local (include-book "kestrel/lists-light/len" :dir :system))
(local (include-book "kestrel/lists-light/take" :dir :system))

(local (include-book "std/basic/controlled-configuration" :dir :system))
(local (acl2::controlled-configuration))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defrule character-alistp-of-cons
  (equal (character-alistp (cons a x))
         (and (consp a)
              (characterp (car a))
              (character-alistp x)))
  :enable character-alistp)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defrule append-of-take-and-nthcdr-free
  (implies (and (equal y (nthcdr n x))
                (<= (nfix n) (len x)))
           (equal (append (take n x) y)
                  x)))

(defruled nthcdr-as-cons-nth
  (implies (< (nfix n) (len x))
           (equal (nthcdr n x)
                  (cons (nth n x) (nthcdr (+ 1 (nfix n)) x))))
  :induct (nthcdr n x)
  :enable (nthcdr nth nfix))

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

(defrule byte-listp-when-unsigned-byte-listp-8
  (implies (acl2::unsigned-byte-listp 8 x)
           (byte-listp x))
  :induct (len x)
  :enable (byte-listp bytep acl2::unsigned-byte-listp (:induction len)))

(defrule byte-listp-when-all-unsigned-byte-p-8
  (implies (and (acl2::all-unsigned-byte-p 8 x)
                (true-listp x))
           (byte-listp x))
  :induct (len x)
  :enable (byte-listp bytep acl2::all-unsigned-byte-p (:induction len)))
