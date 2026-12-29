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
| `SSTORE` | 20000 for zero to non-zero, 5000 otherwise, plus 2100 when the slot is cold | priced by original value, with refunds (EIP-2200, EIP-3529) |
| `SLOAD` | 100 warm, 2100 cold (EIP-2929) | the same |
| call base | 100 warm, 2600 cold, plus 9000 on a value transfer | the same |
| value transfer | 9000 flat | 9000, and no stipend accounting for the callee's balance |
| account access (`BALANCE`, `EXTCODE*`) | 100 warm, 2600 cold | the same |
| `CREATE2` hash | 6 a word | 6 a word, which is right; the address derivation is exact |
| modexp precompile | 200 + 3 a word | EIP-2565 per-operation pricing |
| refunds | none | a refund counter, capped at a fifth of the gas used |

Warm and cold are tracked the way EIP-2929 specifies: the set lives for the
whole execution, every frame shares it, the sender, the call target and the ten
precompiles start warm, and a revert does not put anything back. So a program
that reads one slot a thousand times is charged 2100 once and 100 for each read
after that, which is what mainnet charges for the reads.

The consequence is measurable rather than theoretical: a program that writes
storage once and reads it a thousand times is charged about 20000 + 2100 + 99900
here, where mainnet charges the same for the reads and less overall because it
refunds the write when the slot is cleared. Gas figures from this interpreter
are useful for comparing two programs against each other, not for predicting a
mainnet bill.

## Why it is not fixed

The warm/cold set is the piece that was missing and is now in place
(`evm/access.go`). What is still missing for storage pricing is the pair that
EIP-2200 needs together: the original value of each slot at the start of the
transaction, and a refund counter settled at the end of it. Pricing a write
against its original value without a refund counter gives numbers that look more
accurate than they are, so the flat write cost stays until both can land
together. The honest state is the table above.

## What the tests pin

`evm/interp_test.go` pins the costs in the first table: a `PUSH`-`PUSH`-`ADD`-
`STOP` program costs 9, and memory written further out costs more than memory
written near the start. The vector files carry a `gas` field per case, and
`tools/genvectors` rewrites those fields from this interpreter, with CI failing on
any drift. A change to a cost shows up as a test failure rather than as a quiet
change to a published number.
