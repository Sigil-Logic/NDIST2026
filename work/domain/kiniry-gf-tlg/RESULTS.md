# Results: the domain model in GF and a type-logical grammar

Run with `python3 check.py` on 2026-12-09 13:14 UTC, as `kiniry` on `Sigil.local`.  Grammatical Framework (GF) version 3.12.0; Lean (version 4.36.0, arm64-apple-darwin24.6.0, commit 611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9, Release).

**All checks pass.**  65 glossary entries, each with a sense in the lexicon and a sentence in the corpus; 116 sentences (105 Def, 8 Finding, 3 Probe); GF parsed them in 0 s, the type-logical grammar read them in both modes in 1 s, and Alloy ran its 27 commands in 102 s.

## Alloy

| Command | Expected | Result | |
|---|---|---|---|
| `Consistent` | instance | instance | ok |
| `Control_sF026_2` | instance | instance | ok |
| `Finding_sF026_2` | no instance | no instance | ok |
| `Control_sF033_1` | instance | instance | ok |
| `Finding_sF033_1` | no instance | no instance | ok |
| `Wide_sD001_3` | instance | instance | ok |
| `Wide_sD009_1` | instance | instance | ok |
| `Wide_sD013_2` | instance | instance | ok |
| `Wide_sD015_1` | instance | instance | ok |
| `Wide_sD017_1` | no instance | no instance | ok |
| `Wide_sD018_1` | instance | instance | ok |
| `Wide_sD022_1` | instance | instance | ok |
| `Wide_sD025_1` | instance | instance | ok |
| `Wide_sD027_2` | instance | instance | ok |
| `Wide_sD028_1` | instance | instance | ok |
| `Wide_sD028_2` | instance | instance | ok |
| `Wide_sD029_1` | instance | instance | ok |
| `Wide_sD047_1` | no instance | no instance | ok |
| `Wide_sD053_1` | instance | instance | ok |
| `Wide_sD055_1` | no instance | no instance | ok |
| `Wide_sD056_1` | instance | instance | ok |
| `Wide_sD057_1` | instance | instance | ok |
| `Wide_sD061_1` | instance | instance | ok |
| `Wide_sD061_2` | instance | instance | ok |
| `Wide_sD062_1` | instance | instance | ok |
| `Wide_sD063_1` | instance | instance | ok |
| `Wide_sD065_2` | instance | instance | ok |

## Sentences

GF: typechecked trees.  TLG: the type-logical grammar's well-sorted readings, and in brackets all its derivations' distinct readings, well sorted or not.  English: its well-sorted readings with wide object scope allowed.

| Id | Kind | Sentence | GF | TLG | English | Reading | |
|---|---|---|---|---|---|---|---|
| D001.1 | Def | every transfer has exactly one initiator. | 1 | 1 (1) | 1 | `(all x0: Transfer \| one x0.initiator)` | ok |
| D001.2 | Def | every transfer has exactly one responder. | 1 | 1 (1) | 1 | `(all x0: Transfer \| one x0.responder)` | ok |
| D001.3 | Def | every transfer moves exactly one file. | 1 | 1 (1) | 2 | `(all x0: Transfer \| (one x1: File \| x0 -> x1 in moves))` | ok |
| D001.4 | Def | every transfer has exactly one request. | 1 | 1 (1) | 1 | `(all x0: Transfer \| one x0.request)` | ok |
| D002.1 | Def | every transfer has exactly two endpoints. | 1 | 1 (1) | 1 | `(all x0: Transfer \| #x0.endpoints = 2)` | ok |
| D002.2 | Def | for every transfer T, the initiator of T is an endpoint of T. | 1 | 1 (1) | 1 | `(all T: Transfer \| T.initiator in T.endpoints)` | ok |
| D002.3 | Def | for every transfer T, the responder of T is an endpoint of T. | 1 | 1 (1) | 1 | `(all T: Transfer \| T.responder in T.endpoints)` | ok |
| D002.4 | Def | every transport address has exactly one port. | 1 | 1 (1) | 1 | `(all x0: Address \| one x0.port)` | ok |
| P002.5 | Probe | every endpoint has exactly one port. | 1 | 1 (2) | 1 | `(all x0: Address \| one x0.port)` | ok |
| D003.1 | Def | for every transfer T, the initiator of T sends the request of T. | 1 | 1 (1) | 1 | `(all T: Transfer \| T.initiator -> T.request in sends)` | ok |
| D003.2 | Def | for every transfer T, the initiator of T is a device. | 1 | 1 (1) | 1 | `(all T: Transfer \| T.initiator in Device)` | ok |
| D004.1 | Def | for every transfer T, the responder of T receives the request of T. | 1 | 1 (1) | 1 | `(all T: Transfer \| T.responder -> T.request in receives)` | ok |
| D004.2 | Def | for every transfer T, the responder of T is a server. | 1 | 1 (1) | 1 | `(all T: Transfer \| T.responder in Server)` | ok |
| D005.1 | Def | for every read T, the sender of T is the responder of T. | 1 | 1 (1) | 1 | `(all T: Transfer \| (T in Read implies T.sender = T.responder))` | ok |
| D005.2 | Def | for every write T, the sender of T is the initiator of T. | 1 | 1 (1) | 1 | `(all T: Transfer \| (T in Write implies T.sender = T.initiator))` | ok |
| D006.1 | Def | for every read T, the receiver of T is the initiator of T. | 1 | 1 (1) | 1 | `(all T: Transfer \| (T in Read implies T.receiver = T.initiator))` | ok |
| D006.2 | Def | for every write T, the receiver of T is the responder of T. | 1 | 1 (1) | 1 | `(all T: Transfer \| (T in Write implies T.receiver = T.responder))` | ok |
| D007.1 | Def | for every transfer T, the request of T goes to port 69. | 1 | 1 (1) | 1 | `(all T: Transfer \| T.request -> Port69 in goesTo)` | ok |
| D007.2 | Def | for every transfer T, the responder TID of T is not port 69. | 1 | 1 (1) | 1 | `(all T: Transfer \| (not T.responderTid = Port69))` | ok |
| D008.1 | Def | every request has exactly one filename. | 1 | 1 (1) | 1 | `(all x0: Packet \| (x0 in Request implies one x0.filename))` | ok |
| D008.2 | Def | every request has exactly one mode. | 1 | 1 (1) | 1 | `(all x0: Packet \| (x0 in Request implies one x0.mode))` | ok |
| D008.3 | Def | every RRQ is a request. | 1 | 1 (1) | 1 | `(all x0: Packet \| (x0 in Rrq implies x0 in Request))` | ok |
| D008.4 | Def | every WRQ is a request. | 1 | 1 (1) | 1 | `(all x0: Packet \| (x0 in Wrq implies x0 in Request))` | ok |
| F008.5 | Finding | every RRQ is a read. | 0 | 0 (1) | 0 | TLG: Read wants Transfer, not Packet.  GF: Couldn't match expected type VP Packet against inferred type VP Transfer. | ok |
| D008.6 | Def | for every read T, the request of T is an RRQ. | 1 | 1 (1) | 1 | `(all T: Transfer \| (T in Read implies T.request in Rrq))` | ok |
| D009.1 | Def | every DATA carries exactly one block. | 1 | 1 (2) | 2 | `(all x0: Packet \| (x0 in Data implies (one x1: Octets \| x0 -> x1 in carriesBlock)))` | ok |
| F009.2 | Finding | for every transfer T, every full block of T is the blksize of T. | 0 | 0 (1) | 0 | TLG: = wants Octets, not Num.  GF: Couldn't match expected type VP Octets against inferred type VP Num. | ok |
| D009.3 | Def | for every transfer T, for every block B, B is a full block of T only if the length of B is the blksize of T. | 1 | 1 (1) | 1 | `(all T: Transfer \| (all B: Octets \| (B in T.fullBlocks implies B.length = T.blksize)))` | ok |
| D010.1 | Def | every DATA has exactly one block number. | 1 | 1 (1) | 1 | `(all x0: Packet \| (x0 in Data implies one x0.blockNumber))` | ok |
| D010.2 | Def | every ACK has exactly one block number. | 1 | 1 (1) | 1 | `(all x0: Packet \| (x0 in Ack implies one x0.blockNumber))` | ok |
| D010.3 | Def | for every DATA P, the block number of P is at least 1. | 1 | 1 (1) | 1 | `(all P: Packet \| (P in Data implies P.blockNumber >= 1))` | ok |
| D011.1 | Def | every profile serves octet. | 1 | 1 (1) | 1 | `(all x0: Profile \| x0 -> Octet in serves)` | ok |
| P011.2 | Probe | every direction is a mode. | 0 | 0 (1) | 0 | TLG: Mode wants Mode, not Direction.  GF: Couldn't match expected type VP Direction against inferred type VP Mode. | ok |
| D012.1 | Def | every transfer has exactly one direction. | 1 | 1 (1) | 1 | `(all x0: Transfer \| one x0.direction)` | ok |
| D012.2 | Def | every firmware update is a read. | 1 | 1 (1) | 1 | `(all x0: Transfer \| (x0 in FirmwareUpdate implies x0 in Read))` | ok |
| D013.1 | Def | every packet has exactly one opcode. | 1 | 1 (1) | 1 | `(all x0: Packet \| one x0.opcode)` | ok |
| D013.2 | Def | every datagram carries exactly one packet. | 1 | 1 (2) | 2 | `(all x0: Datagram \| (one x1: Packet \| x0 -> x1 in carriesPacket))` | ok |
| D014.1 | Def | every ERROR has exactly one error code. | 1 | 1 (1) | 1 | `(all x0: Packet \| (x0 in Error implies one x0.errorCode))` | ok |
| D015.1 | Def | no malformed datagram decodes to a packet. | 1 | 1 (1) | 2 | `(no x0: Datagram \| (x0 in Malformed and (some x1: Packet \| x0 -> x1 in decodesTo)))` | ok |
| D016.1 | Def | every option has exactly one name and has exactly one value. | 1 | 1 (1) | 1 | `(all x0: Option \| (one x0.optName and one x0.optValue))` | ok |
| D017.1 | Def | no ERROR refuses an option. | 1 | 1 (1) | 2 | `(no x0: Packet \| (x0 in Error and (some x1: Option \| x0 -> x1 in refuses)))` | ok |
| D017.2 | Def | every transfer has exactly one set of agreed parameters. | 1 | 1 (1) | 1 | `(all x0: Transfer \| one x0.agreed)` | ok |
| D018.1 | Def | every OACK accepts at least one option. | 1 | 1 (3) | 2 | `(all x0: Packet \| (x0 in Oack implies (some x1: Option \| x0 -> x1 in acceptsOption)))` | ok |
| D018.2 | Def | no OACK has a tag. | 1 | 1 (1) | 1 | `(no x0: Packet \| (x0 in Oack and some x0.tag))` | ok |
| D019.1 | Def | for every transfer T, the blksize of T is at least 8. | 1 | 1 (1) | 1 | `(all T: Transfer \| T.blksize >= 8)` | ok |
| D020.1 | Def | every transfer has at most one outstanding packet. | 1 | 1 (1) | 1 | `(all x0: Transfer \| lone x0.outstanding)` | ok |
| F021.1 | Finding | every final block is a DATA. | 0 | 0 (1) | 0 | TLG: Data wants Packet, not Octets.  GF: Couldn't match expected type CN Packet against inferred type CN Octets. | ok |
| D021.2 | Def | every DATA that carries an empty block is final. | 1 | 1 (2) | 1 | `(all x0: Packet \| ((x0 in Data and (some x1: Octets \| (x1 in Empty and x0 -> x1 in carriesBlock))) implies x0 in Final))` | ok |
| D022.1 | Def | every retransmission resends exactly one packet. | 1 | 1 (1) | 2 | `(all x0: Activity \| (x0 in Retransmission implies (one x1: Packet \| x0 -> x1 in resends)))` | ok |
| D023.1 | Def | every endpoint has exactly one retransmission timeout. | 1 | 1 (2) | 1 | `(all x0: Endpoint \| one x0.rto)` | ok |
| D024.1 | Def | every timer event has exactly one generation. | 1 | 1 (1) | 1 | `(all x0: Event \| (x0 in TimerEvent implies one x0.generation))` | ok |
| D025.1 | Def | every dally follows exactly one final ACK. | 1 | 1 (1) | 2 | `(all x0: Activity \| (x0 in Dally implies (one x1: Packet \| ((x1 in Final and x1 in Ack) and x0 -> x1 in follows))))` | ok |
| D026.1 | Def | every handshake has exactly one outcome. | 1 | 1 (2) | 1 | `(all x0: Exchange \| (x0 in Handshake implies one x0.exchangeOutcome))` | ok |
| F026.2 | Finding | for every transfer T, the outcome of T is abandoned only if the endpoint of T gives up. | 1 | 1 (2) | 1 | `(all T: Transfer \| (T.outcome in Abandoned implies (one T.endpoints and T.endpoints in GaveUp)))` | ok |
| D026.2 | Def | for every transfer T, the outcome of T is abandoned only if an endpoint of T gives up. | 1 | 1 (2) | 1 | `(all T: Transfer \| (T.outcome in Abandoned implies (some x0: Endpoint \| (x0 in T.endpoints and x0 in GaveUp))))` | ok |
| D027.1 | Def | no trust anchor is secret. | 1 | 1 (2) | 1 | `(no x0: Key \| (x0 in TrustAnchor and x0 in Secret))` | ok |
| D027.2 | Def | no protocol exchange changes a trust anchor. | 1 | 1 (2) | 2 | `(no x0: Exchange \| (some x1: Key \| (x1 in TrustAnchor and x0 -> x1 in changesKey)))` | ok |
| D028.1 | Def | every encapsulation yields exactly one ciphertext. | 1 | 1 (2) | 2 | `(all x0: Exchange \| (x0 in Encapsulation implies (one x1: Octets \| (x1 in Ciphertext and x0 -> x1 in yieldsOctets))))` | ok |
| D028.2 | Def | every encapsulation yields exactly one shared secret. | 1 | 1 (2) | 2 | `(all x0: Exchange \| (x0 in Encapsulation implies (one x1: Key \| (x1 in SharedSecret and x0 -> x1 in yieldsKey))))` | ok |
| D029.1 | Def | every handshake establishes exactly one session. | 1 | 1 (1) | 2 | `(all x0: Exchange \| (x0 in Handshake implies (one x1: Session \| x0 -> x1 in establishes)))` | ok |
| D029.2 | Def | every handshake authenticates the server. | 1 | 1 (1) | 1 | `(all x0: Exchange \| (x0 in Handshake implies x0 -> TheServer in authenticates))` | ok |
| D029.3 | Def | no handshake authenticates the device. | 1 | 1 (1) | 1 | `(no x0: Exchange \| (x0 in Handshake and x0 -> TheDevice in authenticates))` | ok |
| D030.1 | Def | every handshake has exactly one transcript hash. | 1 | 1 (1) | 1 | `(all x0: Exchange \| (x0 in Handshake implies one x0.transcriptHash))` | ok |
| D031.1 | Def | every session has exactly one session id. | 1 | 1 (1) | 1 | `(all x0: Session \| one x0.sid)` | ok |
| D031.2 | Def | every session has exactly one session key. | 1 | 1 (1) | 1 | `(all x0: Session \| one x0.sessionKey)` | ok |
| D032.1 | Def | no session id is secret. | 1 | 1 (2) | 1 | `(no x0: SessionId \| x0 in SecretId)` | ok |
| F033.1 | Finding | every exchange that authenticates the server is a key confirmation. | 1 | 1 (1) | 1 | `(all x0: Exchange \| (x0 -> TheServer in authenticates implies x0 in KeyConfirmation))` | ok |
| D033.2 | Def | every key confirmation authenticates the server. | 1 | 1 (1) | 1 | `(all x0: Exchange \| (x0 in KeyConfirmation implies x0 -> TheServer in authenticates))` | ok |
| D033.3 | Def | no handshake is a key confirmation. | 1 | 1 (1) | 1 | `(no x0: Exchange \| (x0 in Handshake and x0 in KeyConfirmation))` | ok |
| D034.1 | Def | every authenticated transfer has exactly one transfer nonce. | 1 | 1 (1) | 1 | `(all x0: Transfer \| (x0 in Authenticated implies one x0.nonce))` | ok |
| D035.1 | Def | every authenticated transfer has exactly one transfer binding. | 1 | 1 (1) | 1 | `(all x0: Transfer \| (x0 in Authenticated implies one x0.binding))` | ok |
| D036.1 | Def | every authenticated transfer has exactly one data key. | 1 | 1 (1) | 1 | `(all x0: Transfer \| (x0 in Authenticated implies one x0.dataKey))` | ok |
| D036.2 | Def | every authenticated transfer has exactly one ACK key. | 1 | 1 (1) | 1 | `(all x0: Transfer \| (x0 in Authenticated implies one x0.ackKey))` | ok |
| D037.1 | Def | every ADATA has exactly one tag. | 1 | 1 (1) | 1 | `(all x0: Packet \| (x0 in Adata implies one x0.tag))` | ok |
| D037.2 | Def | every AACK has exactly one tag. | 1 | 1 (1) | 1 | `(all x0: Packet \| (x0 in Aack implies one x0.tag))` | ok |
| D038.1 | Def | no ADATA is encrypted. | 1 | 1 (1) | 1 | `(no x0: Packet \| (x0 in Adata and x0 in Encrypted))` | ok |
| D038.2 | Def | no AACK is encrypted. | 1 | 1 (1) | 1 | `(no x0: Packet \| (x0 in Aack and x0 in Encrypted))` | ok |
| D039.1 | Def | for every authenticated transfer T, the set of agreed parameters of T accepts pqsid. | 1 | 1 (3) | 1 | `(all T: Transfer \| (T in Authenticated implies T.agreed -> Pqsid in agreedAccepts))` | ok |
| D040.1 | Def | every transfer that moves a protected file is authenticated. | 1 | 1 (1) | 1 | `(all x0: Transfer \| ((some x1: File \| (x1 in Protected and x0 -> x1 in moves)) implies x0 in Authenticated))` | ok |
| D041.1 | Def | every firmware container has exactly one header. | 1 | 1 (1) | 1 | `(all x0: Image \| one x0.header)` | ok |
| D041.2 | Def | every firmware container has exactly one signature. | 1 | 1 (1) | 1 | `(all x0: Image \| one x0.signature)` | ok |
| D042.1 | Def | every image has exactly one device class. | 1 | 1 (1) | 1 | `(all x0: Image \| one x0.deviceClass)` | ok |
| D043.1 | Def | for every image I, the device accepts I only if the version of I is greater than the version of the running image of the device. | 1 | 1 (3) | 1 | `(all I: Image \| (TheDevice -> I in acceptsImage implies I.version > TheDevice.runningImage.version))` | ok |
| D044.1 | Def | for every image I, the device accepts I only if the epoch of I is at least the rollback floor of the device. | 1 | 1 (3) | 1 | `(all I: Image \| (TheDevice -> I in acceptsImage implies I.epoch >= TheDevice.floor))` | ok |
| F045.1 | Finding | the rollback floor of the device is an epoch that the device accepts. | 0 | 0 (3) | 0 | TLG: acceptsImage wants Image, not Num; acceptsOption wants Packet, not Endpoint; agreedAccepts wants Agreed, not Endpoint.  GF: Couldn't match expected type V2 Endpoint Num against inferred type V2 Agreed Option; Couldn't match expected type V2 Endpoint Num against inferred type V2 Endpoint Image; Couldn't match expected type V2 Endpoint Num against inferred type V2 Packet Option. | ok |
| D045.2 | Def | the device has exactly one rollback floor. | 1 | 1 (1) | 1 | `one TheDevice.floor` | ok |
| F045.3 | Finding | the rollback floor of the device is an epoch that the device boots. | 0 | 0 (2) | 0 | TLG: activityBoots wants Activity, not Endpoint; boots wants Slot, not Num.  GF: Couldn't match expected type V2 Endpoint Num against inferred type V2 Activity Slot; Couldn't match expected type V2 Endpoint Num against inferred type V2 Endpoint Slot. | ok |
| D046.1 | Def | every image has exactly one acceptance verdict. | 1 | 1 (1) | 1 | `(all x0: Image \| one x0.verdict)` | ok |
| D047.1 | Def | every slot holds at most one container. | 1 | 1 (1) | 2 | `(all x0: Slot \| (lone x1: Image \| x0 -> x1 in holds))` | ok |
| D047.2 | Def | the device has exactly two slots. | 1 | 1 (1) | 1 | `#TheDevice.slots = 2` | ok |
| D048.1 | Def | the update agent does not write the active slot of the device. | 1 | 1 (1) | 1 | `(not UpdateAgent -> TheDevice.activeSlot in writes)` | ok |
| P048.2 | Probe | the active slot of the device is a slot that holds an image that the device boots. | 1 | 1 (4) | 1 | `((some x0: Image \| TheDevice.activeSlot -> x0 in holds) and TheDevice -> TheDevice.activeSlot in boots)` | ok |
| D049.1 | Def | the device has at most one pending slot. | 1 | 1 (1) | 1 | `lone TheDevice.pendingSlot` | ok |
| D050.1 | Def | every boot control record has exactly two copies. | 1 | 1 (1) | 1 | `(all x0: Record \| #x0.copies = 2)` | ok |
| D050.2 | Def | every copy has exactly one sequence number. | 1 | 1 (1) | 1 | `(all x0: Copy \| one x0.seqno)` | ok |
| D051.1 | Def | the update agent belongs to F6. | 1 | 1 (1) | 1 | `UpdateAgent -> F6 in belongsTo` | ok |
| D052.1 | Def | the boot selector belongs to F6. | 1 | 1 (1) | 1 | `BootSelector -> F6 in belongsTo` | ok |
| D052.2 | Def | the bootloader runs the boot selector. | 1 | 1 (2) | 1 | `Bootloader -> BootSelector in runsProgram` | ok |
| D053.1 | Def | every trial boot boots the pending slot of the device. | 1 | 1 (2) | 2 | `(all x0: Activity \| (x0 in TrialBoot implies (one TheDevice.pendingSlot and x0 -> TheDevice.pendingSlot in activityBoots)))` | ok |
| D054.1 | Def | every commit raises the rollback floor of the device. | 1 | 1 (1) | 1 | `(all x0: Activity \| (x0 in Commit implies x0 -> TheDevice.floor in raises))` | ok |
| D055.1 | Def | no recovery boots a slot. | 1 | 1 (2) | 2 | `(no x0: Activity \| (x0 in Recovery and (some x1: Slot \| x0 -> x1 in activityBoots)))` | ok |
| F055.2 | Finding | no valid slot is at least the rollback floor of the device. | 0 | 0 (1) | 0 | TLG: >= wants Num, not Slot.  GF: Couldn't match expected type VP Slot against inferred type VP Num. | ok |
| D056.1 | Def | every part is realized by at least one component. | 1 | 1 (1) | 2 | `(all x0: Part \| (some x1: Component \| x1 -> x0 in realizes))` | ok |
| D057.1 | Def | every component that realizes a part reports exactly one name. | 1 | 1 (1) | 2 | `(all x0: Component \| ((some x1: Part \| x0 -> x1 in realizes) implies (one x1: Name \| x0 -> x1 in reports)))` | ok |
| D058.1 | Def | the crypto provider is a substrate element. | 1 | 1 (1) | 1 | `CryptoProvider in Substrate` | ok |
| D058.2 | Def | every driver is a substrate element. | 1 | 1 (1) | 1 | `(all x0: Element \| (x0 in Driver implies x0 in Substrate))` | ok |
| D059.1 | Def | the device driver is not the server driver. | 1 | 1 (1) | 1 | `(not DeviceDriver = ServerDriver)` | ok |
| D060.1 | Def | every PQ part calls the crypto provider. | 1 | 1 (2) | 1 | `(all x0: Part \| (x0 in PQPart implies x0 -> CryptoProvider in callsElement))` | ok |
| D061.1 | Def | every step takes exactly one event. | 1 | 1 (1) | 2 | `(all x0: Step \| (one x1: Event \| x0 -> x1 in takes))` | ok |
| D061.2 | Def | every step calls exactly one part. | 1 | 1 (2) | 2 | `(all x0: Step \| (one x1: Part \| x0 -> x1 in callsPart))` | ok |
| D062.1 | Def | every trace runs exactly one part. | 1 | 1 (2) | 2 | `(all x0: Trace \| (one x1: Part \| x0 -> x1 in runsPart))` | ok |
| D062.2 | Def | every trace has exactly one verdict. | 1 | 1 (1) | 1 | `(all x0: Trace \| one x0.traceVerdict)` | ok |
| D063.1 | Def | no step changes a build parameter. | 1 | 1 (2) | 2 | `(no x0: Step \| (some x1: Parameter \| x0 -> x1 in changesParam))` | ok |
| D064.1 | Def | every requirement has at most one feature. | 1 | 1 (1) | 1 | `(all x0: Requirement \| lone x0.feature)` | ok |
| D065.1 | Def | every profile has exactly one conformance claim. | 1 | 1 (1) | 1 | `(all x0: Profile \| one x0.claim)` | ok |
| D065.2 | Def | every profile composes at least one part. | 1 | 1 (1) | 2 | `(all x0: Profile \| (some x1: Part \| x0 -> x1 in composes))` | ok |

## English readings beyond the surface one

- D001.3: `(one x0: File | (all x1: Transfer | x1 -> x0 in moves))`
- D009.1: `(one x0: Octets | (all x1: Packet | (x1 in Data implies x1 -> x0 in carriesBlock)))`
- D013.2: `(one x0: Packet | (all x1: Datagram | x1 -> x0 in carriesPacket))`
- D015.1: `(some x0: Packet | (no x1: Datagram | (x1 in Malformed and x1 -> x0 in decodesTo)))`
- D017.1: `(some x0: Option | (no x1: Packet | (x1 in Error and x1 -> x0 in refuses)))`
- D018.1: `(some x0: Option | (all x1: Packet | (x1 in Oack implies x1 -> x0 in acceptsOption)))`
- D022.1: `(one x0: Packet | (all x1: Activity | (x1 in Retransmission implies x1 -> x0 in resends)))`
- D025.1: `(one x0: Packet | ((x0 in Final and x0 in Ack) and (all x1: Activity | (x1 in Dally implies x1 -> x0 in follows))))`
- D027.2: `(some x0: Key | (x0 in TrustAnchor and (no x1: Exchange | x1 -> x0 in changesKey)))`
- D028.1: `(one x0: Octets | (x0 in Ciphertext and (all x1: Exchange | (x1 in Encapsulation implies x1 -> x0 in yieldsOctets))))`
- D028.2: `(one x0: Key | (x0 in SharedSecret and (all x1: Exchange | (x1 in Encapsulation implies x1 -> x0 in yieldsKey))))`
- D029.1: `(one x0: Session | (all x1: Exchange | (x1 in Handshake implies x1 -> x0 in establishes)))`
- D047.1: `(lone x0: Image | (all x1: Slot | x1 -> x0 in holds))`
- D053.1: `(one TheDevice.pendingSlot and (all x0: Activity | (x0 in TrialBoot implies x0 -> TheDevice.pendingSlot in activityBoots)))`
- D055.1: `(some x0: Slot | (no x1: Activity | (x1 in Recovery and x1 -> x0 in activityBoots)))`
- D056.1: `(some x0: Component | (all x1: Part | x0 -> x1 in realizes))`
- D057.1: `(one x0: Name | (all x1: Component | ((some x2: Part | x1 -> x2 in realizes) implies x1 -> x0 in reports)))`
- D061.1: `(one x0: Event | (all x1: Step | x1 -> x0 in takes))`
- D061.2: `(one x0: Part | (all x1: Step | x1 -> x0 in callsPart))`
- D062.1: `(one x0: Part | (all x1: Trace | x1 -> x0 in runsPart))`
- D063.1: `(some x0: Parameter | (no x1: Step | x1 -> x0 in changesParam))`
- D065.2: `(some x0: Part | (all x1: Profile | x1 -> x0 in composes))`
