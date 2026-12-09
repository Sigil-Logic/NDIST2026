; PQ-TFTP F2 in ACL2: the PQT package.

(in-package "ACL2")

(include-book "std/portcullis" :dir :system)
(include-book "centaur/fty/portcullis" :dir :system)

(defpkg "PQT"
  (union-eq (set-difference-eq *std-pkg-symbols*
                               '(block))
            '(bebytes=>nat
              bool
              byte
              bytep
              byte-fix
              byte-equiv
              byte-list
              byte-listp
              byte-list-fix
              byte-list-equiv
              byte-list-list
              byte-list-list-equiv
              byte-list-list-fix
              byte-list-listp
              erp
              maybe-msgp
              nat=>bebytes
              reterr
              retok
              ubyte8
              ubyte8p
              ubyte8-fix
              ubyte8-equiv
              ubyte16
              ubyte16p
              ubyte16-fix
              ubyte16-equiv)))
