# Opcode status

Every opcode this interpreter answers, and every one it refuses, in one table.
An opcode that is not implemented fails with `opcode not implemented`, the
opcode and the program counter, so a run stops at the first thing it cannot do
instead of continuing on a wrong answer.

| Range | Opcodes | Status |
| --- | --- | --- |
| `0x00` | `STOP` | implemented |
| `0x01`-`0x0b` | `ADD MUL SUB DIV SDIV MOD SMOD ADDMOD MULMOD EXP SIGNEXTEND` | all implemented |
| `0x10`-`0x1d` | comparisons and bitwise | all implemented: `LT GT SLT SGT EQ ISZERO AND OR XOR NOT BYTE SHL SHR SAR` |
| `0x20` | `SHA3` | implemented (own Keccak-256) |
| `0x30`-`0x3f` | environment and code | `ADDRESS BALANCE ORIGIN CALLER CALLVALUE CALLDATALOAD CALLDATASIZE CALLDATACOPY CODESIZE CODECOPY GASPRICE EXTCODESIZE EXTCODECOPY EXTCODEHASH RETURNDATASIZE RETURNDATACOPY` implemented |
| `0x40`-`0x48` | block context | `BLOCKHASH COINBASE TIMESTAMP NUMBER DIFFICULTY GASLIMIT CHAINID BASEFEE` implemented |
| `0x50`-`0x5b` | stack, memory, storage, flow | `POP MLOAD MSTORE MSTORE8 SLOAD SSTORE JUMP JUMPI PC MSIZE GAS JUMPDEST` implemented |
| `0x5f`-`0x7f` | pushes | `PUSH0 PUSH1..PUSH32` implemented |
| `0x80`-`0x9f` | stack shuffles | `DUP1..DUP16 SWAP1..SWAP16` implemented |
| `0xa0`-`0xa4` | logs | `LOG0..LOG4` implemented |
| `0xf0`-`0xfa` | calls and creation | `CREATE CALL CALLCODE DELEGATECALL CREATE2 STATICCALL` implemented |
| `0xf3`-`0xff` | halts | `RETURN REVERT INVALID SELFDESTRUCT` implemented |
| precompiles `0x01`-`0x0a` | built-in contracts | `ECRECOVER (0x01) SHA256 (0x02) RIPEMD160 (0x03) IDENTITY (0x04) MODEXP (0x05) ECADD (0x06) ECMUL (0x07) BLAKE2F (0x09)` implemented; the other two are not |

## What is missing, and what it would take

- Nothing in the assigned set is missing. `BLOCKHASH` answers from `Block.Hashes`,
  the chain the caller supplies: a number in the last 256 blocks comes back as the
  hash given, and anything else as zero, which is what mainnet does with a number
  it cannot answer for. With no chain supplied it is zero rather than invented.
- `SELFDESTRUCT` moves the balance and deletes the account, which is the
  pre-EIP-6780 behaviour: a contract that is destroyed and recreated in the same
  transaction keeps its address and storage on mainnet since that EIP, and this
  interpreter does not model a transaction, so it cannot make that distinction.
- `ecpairing` and `point evaluation`: the pairing on alt_bn128 and BLS12-381.
  `ecadd` and `ecmul` are done: alt_bn128 point arithmetic in `evm/bn254.go`,
  checked against an independent implementation and against the group order
  (`docs/bn254.md`). `ecrecover` is done: the curve
  arithmetic is in `evm/secp256k1.go` and the tests recover the sender of a real
  mainnet transaction and the published addresses for private keys 1 and 2, so
  the derivation is checked against something outside this repository.
- `ripemd160` is done too, checked against the six published vectors from the
  algorithm's own specification.
