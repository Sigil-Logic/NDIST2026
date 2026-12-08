# Results

Run of `check.sh` on ndist as `ndist`, 2026-12-08T15:51Z.
EverParse/3d v2026.11.28; gcc (GCC) 11.5.0 20240719 (Red Hat 11.5.0-5); the two EverParse runs took 277 s side by side.

| Check | Expected | Observed | Result |
|---|---|---|---|
| Tftp.3d verifies and extracts to C | `EverParse succeeded!` | `EverParse succeeded!` (elapsed 277.44 s, peak 1818764 KB) | PASS |
| decide.c builds against Tftp | no diagnostics, `-Wall -Wextra -Werror` | no diagnostics | PASS |
| the 102 F2 decode steps, on Tftp | no step disagrees; duplicate-name steps are gaps | 100 agree, 2 gap, 0 disagree; 18 encode steps out of scope. | PASS |
| TftpMutant.3d verifies and extracts to C | `EverParse succeeded!` | `EverParse succeeded!` (elapsed 263.82 s, peak 1816284 KB) | PASS |
| decide.c builds against TftpMutant | no diagnostics, `-Wall -Wextra -Werror` | no diagnostics | PASS |
| the 102 F2 decode steps, on the mutant | disagreements, all on the option limit (PQT-SC-109.2) | 5 disagree, all on the option limit | PASS |

## The F2 traces, on Tftp.3d

| Trace | Verdict | Steps | Agree | Gap | Disagree | Title |
|---|---|---:|---:|---:|---:|---|
| PQT-TR-F2-001 | accept | 9 | 9 | 0 | 0 | Well-formed requests decode field for field |
| PQT-TR-F2-002 | accept | 11 | 10 | 1 | 0 | Each malformed request shape decodes to its own error |
| PQT-TR-F2-003 | accept | 13 | 13 | 0 | 0 | A request with several faults reports the first one the decode order meets |
| PQT-TR-F2-004 | accept | 16 | 16 | 0 | 0 | OACK is a base opcode, opcodes 0 and 7 are unknown, and the PQ opcodes need pq_enabled |
| PQT-TR-F2-005 | accept | 12 | 12 | 0 | 0 | DATA payloads are bounded by max_payload, DATA block 0 decodes, and ACK is exactly four octets |
| PQT-TR-F2-006 | accept | 15 | 14 | 1 | 0 | An ERROR needs its terminating zero and nothing after it, any code decodes, and an OACK must name an option |
| PQT-TR-F2-007 | accept | 12 | 12 | 0 | 0 | KEMINIT and KEMREPLY decode only at their exact lengths, and only at version and suite 1 |
| PQT-TR-F2-008 | accept | 11 | 11 | 0 | 0 | An ADATA's payload lies between its block number and its 32-octet tag, and an AACK is exactly 36 octets |
| PQT-TR-F2-009 | accept | 14 |  |  |  | out of scope: an encode trace, and 3d generates no encoder |
| PQT-TR-F2-010 | accept | 4 |  |  |  | out of scope: an encode trace, and 3d generates no encoder |
| PQT-TR-F2-011 | reject | 1 | 1 | 0 | 0 | A dangling option name is dropped and the request decodes as having no options |
| PQT-TR-F2-012 | reject | 1 | 1 | 0 | 0 | Option pairs beyond max_options are ignored and the request decodes with the first sixteen |
| PQT-TR-F2-013 | reject | 1 | 1 | 0 | 0 | An OACK decodes as an unknown opcode |

Decode steps: 100 agree, 2 gap, 0 disagree; 18 encode steps out of scope.

| Step | Expected error | ICD says | Validator | Result |
|---|---|---|---|---|
| PQT-TR-F2-001#1 | OK | accept | accept | agree |
| PQT-TR-F2-001#2 | OK | accept | accept | agree |
| PQT-TR-F2-001#3 | OK | accept | accept | agree |
| PQT-TR-F2-001#4 | OK | accept | accept | agree |
| PQT-TR-F2-001#5 | OK | accept | accept | agree |
| PQT-TR-F2-001#6 | OK | accept | accept | agree |
| PQT-TR-F2-001#7 | OK | accept | accept | agree |
| PQT-TR-F2-001#8 | OK | accept | accept | agree |
| PQT-TR-F2-001#9 | OK | accept | accept | agree |
| PQT-TR-F2-002#1 | EMPTY | reject | reject: _Packet.op: not enough data | agree |
| PQT-TR-F2-002#2 | SHORT_HEADER | reject | reject: _Packet.op: not enough data | agree |
| PQT-TR-F2-002#3 | UNTERMINATED_FILENAME | reject | reject: _Request.filename_rest: not enough data | agree |
| PQT-TR-F2-002#4 | EMPTY_FILENAME | reject | reject: _Request.filename_first: constraint failed | agree |
| PQT-TR-F2-002#5 | UNTERMINATED_MODE | reject | reject: _Request.mode: not enough data | agree |
| PQT-TR-F2-002#6 | INCOMPLETE_OPTION | reject | reject: _Option.value: not enough data | agree |
| PQT-TR-F2-002#7 | INCOMPLETE_OPTION | reject | reject: _Option.value: not enough data | agree |
| PQT-TR-F2-002#8 | EMPTY_OPTION_NAME | reject | reject: _OptionList.options.element: constraint failed | agree |
| PQT-TR-F2-002#9 | DUPLICATE_OPTION | reject | accept | GAP (PQT-SC-109.1, duplicate names are the caller's check) |
| PQT-TR-F2-002#10 | TOO_MANY_OPTIONS | reject | reject: _OptionList.options.element: action failed | agree |
| PQT-TR-F2-002#11 | REQUEST_TOO_LONG | reject | reject: _Request.__precondition: constraint failed | agree |
| PQT-TR-F2-003#1 | UNTERMINATED_FILENAME | reject | reject: _Request.filename_first: not enough data | agree |
| PQT-TR-F2-003#2 | EMPTY_FILENAME | reject | reject: _Request.filename_first: constraint failed | agree |
| PQT-TR-F2-003#3 | UNTERMINATED_MODE | reject | reject: _Request.mode: not enough data | agree |
| PQT-TR-F2-003#4 | INCOMPLETE_OPTION | reject | reject: _Option.name_rest: not enough data | agree |
| PQT-TR-F2-003#5 | INCOMPLETE_OPTION | reject | reject: _Option.value: not enough data | agree |
| PQT-TR-F2-003#6 | EMPTY_OPTION_NAME | reject | reject: _OptionList.options.element: constraint failed | agree |
| PQT-TR-F2-003#7 | DUPLICATE_OPTION | reject | reject: _Option.value: not enough data | agree |
| PQT-TR-F2-003#8 | INCOMPLETE_OPTION | reject | reject: _Option.name_rest: not enough data | agree |
| PQT-TR-F2-003#9 | REQUEST_TOO_LONG | reject | reject: _Request.__precondition: constraint failed | agree |
| PQT-TR-F2-003#10 | TOO_MANY_OPTIONS | reject | reject: _OptionList.options.element: constraint failed | agree |
| PQT-TR-F2-003#11 | TOO_MANY_OPTIONS | reject | reject: _OptionList.options.element: action failed | agree |
| PQT-TR-F2-003#12 | TOO_MANY_OPTIONS | reject | reject: _OptionList.options.element: action failed | agree |
| PQT-TR-F2-003#13 | INCOMPLETE_OPTION | reject | reject: _Option.value: not enough data | agree |
| PQT-TR-F2-004#1 | OK | accept | accept | agree |
| PQT-TR-F2-004#2 | OK | accept | accept | agree |
| PQT-TR-F2-004#3 | UNKNOWN_OPCODE | reject | reject: _Packet.op: constraint failed | agree |
| PQT-TR-F2-004#4 | UNKNOWN_OPCODE | reject | reject: _Packet.op: constraint failed | agree |
| PQT-TR-F2-004#5 | UNKNOWN_OPCODE | reject | reject: _Packet.op: constraint failed | agree |
| PQT-TR-F2-004#6 | UNKNOWN_OPCODE | reject | reject: _Packet.op: constraint failed | agree |
| PQT-TR-F2-004#7 | UNKNOWN_OPCODE | reject | reject: _Packet.op: constraint failed | agree |
| PQT-TR-F2-004#8 | OK | accept | accept | agree |
| PQT-TR-F2-004#9 | UNKNOWN_OPCODE | reject | reject: _Packet.op: constraint failed | agree |
| PQT-TR-F2-004#10 | UNKNOWN_OPCODE | reject | reject: _Packet.op: constraint failed | agree |
| PQT-TR-F2-004#11 | UNKNOWN_OPCODE | reject | reject: _Packet.op: constraint failed | agree |
| PQT-TR-F2-004#12 | OK | accept | accept | agree |
| PQT-TR-F2-004#13 | UNKNOWN_OPCODE | reject | reject: _Packet.op: constraint failed | agree |
| PQT-TR-F2-004#14 | UNKNOWN_OPCODE | reject | reject: _Packet.op: constraint failed | agree |
| PQT-TR-F2-004#15 | UNKNOWN_OPCODE | reject | reject: _Packet.op: constraint failed | agree |
| PQT-TR-F2-004#16 | UNKNOWN_OPCODE | reject | reject: _Packet.op: constraint failed | agree |
| PQT-TR-F2-005#1 | OK | accept | accept | agree |
| PQT-TR-F2-005#2 | PAYLOAD_TOO_LONG | reject | reject: _Data.__precondition: constraint failed | agree |
| PQT-TR-F2-005#3 | OK | accept | accept | agree |
| PQT-TR-F2-005#4 | OK | accept | accept | agree |
| PQT-TR-F2-005#5 | OK | accept | accept | agree |
| PQT-TR-F2-005#6 | OK | accept | accept | agree |
| PQT-TR-F2-005#7 | SHORT_HEADER | reject | reject: _Data.__precondition: constraint failed | agree |
| PQT-TR-F2-005#8 | OK | accept | accept | agree |
| PQT-TR-F2-005#9 | OK | accept | accept | agree |
| PQT-TR-F2-005#10 | SHORT_HEADER | reject | reject: _Body.ack: not enough data | agree |
| PQT-TR-F2-005#11 | BAD_LENGTH | reject | reject: _Packet.: unexpected trailing bytes | agree |
| PQT-TR-F2-005#12 | SHORT_HEADER | reject | reject: _Body.ack: not enough data | agree |
| PQT-TR-F2-006#1 | OK | accept | accept | agree |
| PQT-TR-F2-006#2 | OK | accept | accept | agree |
| PQT-TR-F2-006#3 | OK | accept | accept | agree |
| PQT-TR-F2-006#4 | OK | accept | accept | agree |
| PQT-TR-F2-006#5 | UNTERMINATED_MESSAGE | reject | reject: _Error.message: not enough data | agree |
| PQT-TR-F2-006#6 | UNTERMINATED_MESSAGE | reject | reject: _Error.message: not enough data | agree |
| PQT-TR-F2-006#7 | TRAILING_BYTES | reject | reject: _Packet.: unexpected trailing bytes | agree |
| PQT-TR-F2-006#8 | TRAILING_BYTES | reject | reject: _Packet.: unexpected trailing bytes | agree |
| PQT-TR-F2-006#9 | SHORT_HEADER | reject | reject: _Error.code: not enough data | agree |
| PQT-TR-F2-006#10 | OK | accept | accept | agree |
| PQT-TR-F2-006#11 | EMPTY_OACK | reject | reject: _Oack.__precondition: constraint failed | agree |
| PQT-TR-F2-006#12 | INCOMPLETE_OPTION | reject | reject: _Option.value: not enough data | agree |
| PQT-TR-F2-006#13 | DUPLICATE_OPTION | reject | accept | GAP (PQT-SC-109.1, duplicate names are the caller's check) |
| PQT-TR-F2-006#14 | EMPTY_OPTION_NAME | reject | reject: _Oack.options.element: constraint failed | agree |
| PQT-TR-F2-006#15 | TOO_MANY_OPTIONS | reject | reject: _Oack.options.element: action failed | agree |
| PQT-TR-F2-007#1 | OK | accept | accept | agree |
| PQT-TR-F2-007#2 | BAD_LENGTH | reject | reject: _KemInit.ciphertext: not enough data | agree |
| PQT-TR-F2-007#3 | BAD_LENGTH | reject | reject: _Packet.: unexpected trailing bytes | agree |
| PQT-TR-F2-007#4 | BAD_HS_VERSION | reject | reject: _KemInit.version: constraint failed | agree |
| PQT-TR-F2-007#5 | BAD_HS_VERSION | reject | reject: _KemInit.suite: constraint failed | agree |
| PQT-TR-F2-007#6 | BAD_HS_VERSION | reject | reject: _KemInit.version: constraint failed | agree |
| PQT-TR-F2-007#7 | SHORT_HEADER | reject | reject: _KemInit.suite: not enough data | agree |
| PQT-TR-F2-007#8 | BAD_LENGTH | reject | reject: _KemInit.nonce: not enough data | agree |
| PQT-TR-F2-007#9 | OK | accept | accept | agree |
| PQT-TR-F2-007#10 | BAD_LENGTH | reject | reject: _KemReply.confirm: not enough data | agree |
| PQT-TR-F2-007#11 | BAD_LENGTH | reject | reject: _Packet.: unexpected trailing bytes | agree |
| PQT-TR-F2-007#12 | BAD_HS_VERSION | reject | reject: _KemReply.version: constraint failed | agree |
| PQT-TR-F2-008#1 | OK | accept | accept | agree |
| PQT-TR-F2-008#2 | PAYLOAD_TOO_LONG | reject | reject: _AData.__precondition: constraint failed | agree |
| PQT-TR-F2-008#3 | OK | accept | accept | agree |
| PQT-TR-F2-008#4 | OK | accept | accept | agree |
| PQT-TR-F2-008#5 | BAD_LENGTH | reject | reject: _AData.__precondition: constraint failed | agree |
| PQT-TR-F2-008#6 | BAD_LENGTH | reject | reject: _AData.__precondition: constraint failed | agree |
| PQT-TR-F2-008#7 | SHORT_HEADER | reject | reject: _AData.__precondition: constraint failed | agree |
| PQT-TR-F2-008#8 | OK | accept | accept | agree |
| PQT-TR-F2-008#9 | BAD_LENGTH | reject | reject: _AAck.tag: not enough data | agree |
| PQT-TR-F2-008#10 | BAD_LENGTH | reject | reject: _Packet.: unexpected trailing bytes | agree |
| PQT-TR-F2-008#11 | SHORT_HEADER | reject | reject: _AAck.block: not enough data | agree |
| PQT-TR-F2-011#1 | OK | reject | reject: _Option.value: not enough data | agree |
| PQT-TR-F2-012#1 | OK | reject | reject: _OptionList.options.element: action failed | agree |
| PQT-TR-F2-013#1 | UNKNOWN_OPCODE | accept | accept | agree |

## The disagreements of the mutant

| Step | Expected error | ICD says | Validator | Result |
|---|---|---|---|---|
| PQT-TR-F2-002#10 | TOO_MANY_OPTIONS | reject | accept | DISAGREE |
| PQT-TR-F2-003#11 | TOO_MANY_OPTIONS | reject | accept | DISAGREE |
| PQT-TR-F2-003#12 | TOO_MANY_OPTIONS | reject | accept | DISAGREE |
| PQT-TR-F2-006#15 | TOO_MANY_OPTIONS | reject | accept | DISAGREE |
| PQT-TR-F2-012#1 | OK | reject | accept | DISAGREE |

Every check gave its expected result.
