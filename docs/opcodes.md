# Opcode status

Every opcode this interpreter answers, and every one it refuses, in one table.
An opcode that is not implemented fails with `opcode not implemented`, the
opcode and the program counter, so a run stops at the first thing it cannot do
instead of continuing on a wrong answer.

| Range | Opcodes | Status |
| --- | --- | --- |
| `0x00` | `STOP` | implemented |
| `0x01`-`0x0b` | `ADD MUL SUB DIV SDIV MOD SMOD ADDMOD MULMOD EXP SIGNEXTEND` | `ADD MUL SUB DIV MOD EXP` implemented; `SDIV SMOD ADDMOD MULMOD SIGNEXTEND` not |
| `0x10`-`0x1d` | comparisons and bitwise | `LT GT SLT SGT EQ ISZERO AND OR XOR NOT SHL SHR SAR` implemented; `BYTE` not |
| `0x20` | `SHA3` | implemented (own Keccak-256) |
| `0x30`-`0x3f` | environment and code | `ADDRESS BALANCE ORIGIN CALLER CALLVALUE CALLDATALOAD CALLDATASIZE CALLDATACOPY CODESIZE CODECOPY EXTCODESIZE EXTCODECOPY EXTCODEHASH RETURNDATASIZE RETURNDATACOPY` implemented; `GASPRICE` and `BLOCKHASH` not |
| `0x40`-`0x48` | block context | `COINBASE TIMESTAMP NUMBER DIFFICULTY GASLIMIT CHAINID BASEFEE` implemented |
| `0x50`-`0x5b` | stack, memory, storage, flow | `POP MLOAD MSTORE MSTORE8 SLOAD SSTORE JUMP JUMPI PC MSIZE GAS JUMPDEST` implemented |
| `0x5f`-`0x7f` | pushes | `PUSH0 PUSH1..PUSH32` implemented |
| `0x80`-`0x9f` | stack shuffles | `DUP1..DUP16 SWAP1..SWAP16` implemented |
| `0xa0`-`0xa4` | logs | `LOG0..LOG4` implemented |
| `0xf0`-`0xfa` | calls and creation | `CREATE CALL DELEGATECALL CREATE2 STATICCALL` implemented; `CALLCODE` not |
| `0xf3`-`0xff` | halts | `RETURN REVERT INVALID` implemented; `SELFDESTRUCT` not |
| precompiles `0x01`-`0x09` | built-in contracts | `SHA256 (0x02) IDENTITY (0x04) MODEXP (0x05)` implemented; the other six are not |

## What is missing, and what it would take

- `SDIV`, `SMOD`, `SIGNEXTEND`, `ADDMOD`, `MULMOD`, `BYTE`: each is a few lines.
  They are missing because no vector here exercises them yet, not because they
  are hard.
- `GASPRICE` and `BLOCKHASH`: both need a transaction or a chain this
  interpreter does not model. A hash of a block we do not have would be worse
  than an unsupported opcode.
- `CALLCODE`: deprecated, and its behaviour is a mix of `CALL` and
  `DELEGATECALL`. Worth adding only once something needs it.
- `SELFDESTRUCT`: needs account deletion and the post-EIP-6780 rules about when
  a balance actually moves.
- `ecrecover`, `ripemd160`, `blake2f`, `ecadd`, `ecmul`, `ecpairing`, `point
  evaluation`: real cryptography. `ecrecover` is the one that blocks contracts
  that verify signatures, which is most of them.
