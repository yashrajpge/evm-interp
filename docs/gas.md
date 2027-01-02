# The gas schedule, and where it is not mainnet's

Gas in this interpreter is charged to make execution terminate and to make a
resource-heavy program cost more than a cheap one. It is not a claim of parity
with mainnet, and this file exists so nobody has to infer that from the code.

## What is exact

| Cost | Value | Where |
| --- | --- | --- |
| `PUSH`, `DUP`, `SWAP`, arithmetic, comparisons, `ISZERO` | 3 | `GasVeryLow` |
| `STOP`, `POP`, `PC`, `MSIZE`, `GAS`, `ADDRESS`, `CALLER`, `ORIGIN`, `CALLVALUE`, `PUSH0` | 2 | `GasBase` |
| `JUMPDEST` | 1 | `GasJumpdest` |
| `JUMP` / `JUMPI` | 8 / 10 | `GasMid`, `GasHigh` |
| memory expansion | `3w + w²/512` | `memoryGas` |
| copy cost | 3 per word | `GasCopyWord` |
| `SHA3` | 30 + 6 per word | `GasKeccak`, `GasKeccakWord` |
| `EXP` | 10 + 50 per byte of the exponent | `GasExp`, `GasExpByte` |
| `LOGn` | 375 + 375 a topic + 8 a byte | `GasLog*` |
| call forwarding | all but a 64th (EIP-150), plus a 2300 stipend on value | `interp.go` |
| code deposit | 200 a byte | `GasCodeDeposit` |

These match the mainnet schedule for the opcodes they cover. The memory formula
and the EIP-150 forwarding rule are the two that people usually get wrong, and
both are implemented rather than approximated.

## What is not

| Cost | Here | Mainnet |
| --- | --- | --- |
| `SSTORE` | priced by original value (EIP-2200), plus 2100 when the slot is cold, with the EIP-3529 refund for clearing | the same |
| `SLOAD` | 100 warm, 2100 cold (EIP-2929) | the same |
| call base | 100 warm, 2600 cold, plus 9000 on a value transfer | the same |
| value transfer | 9000 flat | 9000, and no stipend accounting for the callee's balance |
| account access (`BALANCE`, `EXTCODE*`) | 100 warm, 2600 cold | the same |
| `CREATE2` hash | 6 a word | 6 a word, which is right; the address derivation is exact |
| init code | 2 a word (EIP-3860), and 49152 bytes is the limit | the same |
| transaction intrinsic gas | not charged: there is no transaction here | 21000, plus calldata, access list and creation costs (`Transaction.IntrinsicGas`) |
| modexp precompile | 200 + 3 a word | EIP-2565 per-operation pricing |
| blake2f precompile | 1 a round, exact | the same |
| ecadd and ecmul precompiles | 150 and 6000 (EIP-1108), exact | the same |
| refunds | a counter rolled back with a revert, capped at a fifth of the gas used (EIP-3529) | the same |

Warm and cold are tracked the way EIP-2929 specifies: the set lives for the
whole execution, every frame shares it, the sender, the call target and the ten
precompiles start warm, and a revert does not put anything back. So a program
that reads one slot a thousand times is charged 2100 once and 100 for each read
after that, which is what mainnet charges for the reads.

The consequence is measurable rather than theoretical: a program that writes
storage once and reads it a thousand times is charged 20000 + 2100 + 99900 here,
and the same on mainnet apart from the refund rules, which only bite when a slot
is cleared. What is still missing from a mainnet bill is everything outside
these tables: the transaction base fee, calldata cost, access-list costs and the
cost of the transaction's own state changes.

## Why it is not fixed

Both pieces that storage pricing needs now live in `evm/access.go`, which is the
one object that spans a whole execution: the warm/cold set, the original value of
each slot as the transaction found it, and the refund counter. The counter is
rolled back with a revert and capped at a fifth of the gas used when the
execution ends, which is EIP-3529. That is why the table above is short now: the
remaining differences are outside the per-opcode schedule, not inside it.

## What the tests pin

`evm/interp_test.go` pins the costs in the first table: a `PUSH`-`PUSH`-`ADD`-
`STOP` program costs 9, and memory written further out costs more than memory
written near the start. The vector files carry a `gas` field per case, and
`tools/genvectors` rewrites those fields from this interpreter, with CI failing on
any drift. A change to a cost shows up as a test failure rather than as a quiet
change to a published number.
