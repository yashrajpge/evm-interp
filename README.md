# evm-interp

An EVM interpreter written from scratch in Go, no dependencies, that executes
real contract bytecode: a 256-bit stack machine with memory, storage, calldata,
gas and the jump rules the EVM actually enforces.

It exists because the other two repos here read contracts without running them.
`evm-abi-lab` decodes calldata and `solguard` pattern-matches source. Neither can
answer "what does this bytecode do", which is the question that matters once a
contract is deployed and there is no source to read.

## What it does

- Executes a message call: code, calldata, gas, caller, call value.
- Returns the return data, the storage writes, the gas used and, on a fault, why.
- Enforces the rules a naive stack machine gets wrong: 1024-deep stack limit,
  jumps only to a `JUMPDEST` that is an instruction rather than `PUSH` data,
  memory that grows in 32-byte words with the mainnet quadratic gas term,
  `PUSH` past the end of code padded with zeros, operands taken top-first.
- Distinguishes a revert (data plus unused gas) from a fault (all gas consumed).

## Opcodes

Implemented: `STOP ADD MUL SUB DIV MOD EXP LT GT SLT SGT EQ ISZERO AND OR XOR
NOT SHL SHR SAR MLOAD MSTORE MSTORE8 SLOAD SSTORE JUMP JUMPI PC MSIZE GAS
JUMPDEST PUSH0 PUSH1..PUSH32 DUP1..DUP16 SWAP1..SWAP16 POP CALLDATALOAD
CALLDATASIZE CALLDATACOPY CODESIZE CODECOPY ADDRESS ORIGIN CALLER CALLVALUE
RETURN REVERT INVALID`.

Not implemented, and it says so rather than guessing: `SHA3` (needs Keccak-256,
which is not in the standard library), all external calls (`CALL`, `CALLCODE`,
`DELEGATECALL`, `STATICCALL`, `CREATE`, `CREATE2`), logs (`LOG0..LOG4`), and the
environment opcodes that need a block (`BLOCKHASH`, `COINBASE`, `TIMESTAMP`,
`NUMBER`, `DIFFICULTY`, `GASLIMIT`, `CHAINID`, `SELFBALANCE`, `BALANCE`,
`EXTCODE*`, `RETURNDATA*`). Each one fails with `opcode not implemented` and the
opcode, at the program counter, so a run stops at the first thing it cannot do
instead of quietly producing a wrong answer.

## Verified

```
go test ./...
```

Two kinds of test:

- **Unit tests** (`evm/interp_test.go`) pin the semantics that are easy to get
  backwards: which operand is which, two's-complement comparisons and shifts,
  memory growth in words, revert versus fault, gas accounting that adds up, and
  a loop that sums 1 to 10 assembled label by label.
- **Vector tests** (`evm/vectors_test.go`) read files in the
  [ethereum/tests](https://github.com/ethereum/tests) VMTests shape from
  `tests/vectors/vm/`: `exec.code`, `exec.data`, `exec.gas`, `exec.value`,
  `out`, `gas`, `post.storage`. 11 cases today, covering arithmetic and its
  wrapping, storage round trips, calldata, `MSTORE8`, `CODESIZE`, `CALLVALUE`
  and an empty return.

## What the vectors are not

They are written by hand in the ethereum/tests format; they are **not** a copy of
the official fixtures. The official VMTests exercise every opcode, including the
ones above that are not implemented, and they need the full format surface
(network selection, pre-state accounts, `gas` as an exact number that depends on
the fork). Running the official suite is the next real step, not a claim in this
file.

The `gas` field in these vectors is **this interpreter's own accounting**. It
pins the schedule so a change that makes execution cheaper or dearer fails a
test. It is not evidence of mainnet gas parity, and the gas schedule here is
already known to differ in two places:

- `SSTORE` uses a flat 20,000 for a zero-to-nonzero write and 5,000 otherwise.
  Mainnet, since EIP-2200 and EIP-2929, prices by original value, refunds and
  warm/cold access.
- Storage reads are a flat 100 gas, with no cold/warm distinction and no access
  list accounting.

## Use

```go
res := evm.Execute(evm.Config{
    Code:     bytecode,     // the contract's deployed code
    Calldata: calldata,     // the message data, selector included
    Gas:      100_000,
    Caller:   callerAddress,
    Value:    big.NewInt(0),
})
if res.Err != nil {
    // res.Reverted says whether it was a revert; res.Return holds revert data
}
fmt.Println(res.Return, res.Storage, res.GasUsed)
```

## Limits, plainly

- No external calls, so it cannot run most real contracts: anything that calls
  another contract, emits a log or hashes stops at the first such opcode.
- No `SHA3`, so no mapping lookups (Solidity hashes the key to find the slot).
- Storage is a map of 32-byte slots held in memory; there is no trie, no
  original-value tracking and therefore no accurate refund accounting.
- Gas is exact for the opcodes whose costs are pinned in `evm/gas.go` and
  approximate for storage, as above.
- No precompiles, no create, no code deposit cost, no EIP-3860 init-code limit.
- Single-threaded, one call at a time, no state trie, no block context.

The point of the repo is the part that is done and checked. The list above is
what a reader should hold against it.

## Layout

```
evm/stack.go      the 1024-deep operand stack, top-first access
evm/memory.go     byte-addressable memory that grows in words
evm/gas.go        the schedule, with the memory formula written out
evm/interp.go     the interpreter loop and every opcode
evm/interp_test.go   unit tests, including a hand-assembled loop
evm/vectors_test.go  the ethereum/tests-shaped vector runner
tests/vectors/vm/    the vector files
tools/genvectors/    rewrites the gas fields of the vectors from this interpreter
```

## License

MIT. See `LICENSE`.
