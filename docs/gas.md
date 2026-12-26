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
| `SSTORE` | 20000 for zero to non-zero, 5000 otherwise | priced by original value, with refunds (EIP-2200) |
| `SLOAD` | 100 flat | 100 warm, 2100 cold (EIP-2929) |
| call base | 700 flat | 700 plus 2600 cold account access |
| value transfer | 9000 flat | 9000, and no stipend accounting for the callee's balance |
| account access (`BALANCE`, `EXTCODE*`) | 100 flat | 100 warm, 2600 cold |
| `CREATE2` hash | 6 a word | 6 a word, which is right; the address derivation is exact |
| modexp precompile | 200 + 3 a word | EIP-2565 per-operation pricing |
| refunds | none | a refund counter, capped at a fifth of the gas used |

The consequence is measurable rather than theoretical: a program that writes
storage once and reads it a thousand times is charged about 20000 + 100000 here,
where mainnet would charge about 20000 + 100 × 100 + 2100 × 900 once the slot
goes cold. Gas figures from this interpreter are useful for comparing two
programs against each other, not for predicting a mainnet bill.

## Why it is not fixed

Accurate storage pricing needs three things this interpreter does not have: the
original value of a slot at the start of the transaction (so a refund can be
computed), a warm/cold access set that spans the whole transaction rather than
one frame, and a refund counter that is settled at the end of the transaction.
Each is a real piece of work, and doing one without the others produces numbers
that look more accurate than they are. The honest state is the table above.

## What the tests pin

`evm/interp_test.go` pins the costs in the first table: a `PUSH`-`PUSH`-`ADD`-
`STOP` program costs 9, and memory written further out costs more than memory
written near the start. The vector files carry a `gas` field per case, and
`tools/genvectors` rewrites those fields from this interpreter, with CI failing on
any drift. A change to a cost shows up as a test failure rather than as a quiet
change to a published number.
