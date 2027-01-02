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

Implemented: `STOP ADD MUL SUB DIV SDIV MOD SMOD ADDMOD MULMOD EXP SIGNEXTEND
LT GT SLT SGT EQ ISZERO AND OR XOR NOT BYTE SHL SHR SAR SHA3 MLOAD MSTORE
MSTORE8 SLOAD SSTORE JUMP JUMPI PC MSIZE GAS JUMPDEST PUSH0 PUSH1..PUSH32
DUP1..DUP16 SWAP1..SWAP16 POP CALLDATALOAD CALLDATASIZE CALLDATACOPY CODESIZE
CODECOPY ADDRESS ORIGIN CALLER CALLVALUE GASPRICE BALANCE SELFBALANCE
EXTCODESIZE EXTCODECOPY EXTCODEHASH CALL CALLCODE DELEGATECALL STATICCALL
RETURNDATASIZE RETURNDATACOPY LOG0..LOG4 COINBASE TIMESTAMP NUMBER DIFFICULTY
GASLIMIT CHAINID BASEFEE CREATE CREATE2 SELFDESTRUCT RETURN REVERT INVALID`.

Every assigned opcode is implemented, `BLOCKHASH` included: it answers from the
chain the caller supplies in `Block.Hashes` and returns zero for a block it cannot
answer for. Two of the ten precompiles are also missing: the alt_bn128 pairing (0x08) and point evaluation (0x0a) have no
implementation, and a call to one
fails the frame with `precompile not implemented` rather than returning empty
data as if it had worked. Every
unsupported opcode fails with `opcode not implemented` and the opcode, at the
program counter, so a run stops at the first thing it cannot do instead of
quietly producing a wrong answer.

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
  `out`, `gas`, `post.storage`, plus an optional `world` of accounts to call
  into, which is how a `CALL` can be a vector rather than a unit test. 18 cases
  today across two files: arithmetic and its wrapping, signed division, `BYTE`,
  `SIGNEXTEND`, storage round trips, calldata, `MSTORE8`, `CODESIZE`,
  `CALLVALUE`, `SHA3`, an empty return, and two calls.
- **Call vectors** (`tests/vectors/vm/calls.json`) put a contract in the `world`
  field and call it, so a nested frame is checked by the same runner as
  everything else.
- **Keccak tests** (`evm/keccak_test.go`) pin the hash against published vectors
  (the empty string, `abc`, the fox sentence, and the `transfer(address,uint256)`
  selector), across the 136-byte rate boundary, and against SHA3-256, which pads
  differently and would give a different answer if the padding byte changed.

## Two files that are honest about the gaps

- `docs/gas.md` lists what the schedule here matches on mainnet and what it does
  not, with the reason: accurate storage pricing needs original slot values, a
  warm/cold set that spans the transaction, and a refund counter, and doing one
  without the others produces numbers that look more accurate than they are.
- `docs/opcodes.md` is every opcode with its status, and what each missing one
  would take. Two of the ten precompiles are on that list.

## What the vectors are not

They are written by hand in the ethereum/tests format; they are **not** a copy of
the official fixtures. The official VMTests exercise every opcode, including the
ones above that are not implemented, and they need the full format surface
(network selection, pre-state accounts, `gas` as an exact number that depends on
the fork). `cmd/vmtests` runs them against pinned fixtures, and the section below
reports what that run gives; it is a conformance result, not a claim of gas
parity, and `docs/vmtests.md` says why.

The `gas` field in these vectors is **this interpreter's own accounting**. It
pins the schedule so a change that makes execution cheaper or dearer fails a
test. It is not evidence of mainnet gas parity, and the gas schedule here is
already known to differ in two places:

- `SSTORE` follows EIP-2200: a write is priced against the value the slot held
  when the execution started, a second write to the same slot is a read, and
  clearing a slot earns the EIP-3529 refund. The refund counter is rolled back
  with a revert and capped at a fifth of the gas used.
- Gas figures come from the warm/cold access set and the refund counter, both of
  which span the whole execution. What they do not include is anything outside
  the opcode schedule: the transaction base fee, calldata and access-list costs.

## The official test suite

`cmd/vmtests` runs the VMTests from the Ethereum test suite against the
interpreter, because a test written here only checks what its author thought of.
The format is legacy and covers Constantinople only: `ethereum/tests` at
`c67e485ff8b5be9abc8ad15345ec21aa22e290d9` no longer ships it, and
`ethereum/legacytests` at `1f581b8ccdc4c63acf5f2c5c1b155c690c32a8eb` is where it
lives now. Over those 609 fixtures the first run gave:

```
cases: 67 passed, 437 gas differs, 0 failed, 105 skipped
```

Every case that can run produces the right output and the right post state. The
gas differs because the fixtures are priced for Constantinople while this
interpreter charges a Berlin/London schedule, so the counts are reported apart
rather than added up; skipped cases have a `callcreates` list or an empty `post`.
The run found two bugs: `MSIZE` was not a multiple of 32, because memory grew to
fit the last byte rather than the last word, and the harness was not passing the
fixture's `gasPrice` to `GASPRICE`. `docs/vmtests.md` has the details.

## Transactions

`evm/tx.go` decodes raw transactions (legacy, EIP-2930 and EIP-1559), recomputes
the signing hash and recovers the sender with the same curve code the ecrecover
precompile uses, refuses a malleable signature (EIP-2) and computes the intrinsic
gas. Three real mainnet transactions are the test anchor: two round-trip to the
exact bytes they came from, hash to their published hash and recover to the sender
the network reports, and the third is a contract creation whose derived address
matches the one the chain recorded. `go run ./cmd/txinfo <raw hex>` prints
the same fields. `docs/transactions.md` has the details, including what is not
handled: blob transactions, the EIP-2 low-s rule, and intrinsic gas.

## Keccak, and why it is here rather than imported

The standard library has SHA3-256 and not Keccak-256, and the two are different
functions: NIST changed the padding byte from `0x01` to `0x06` after Ethereum had
already fixed its hash. A dependency for one permutation would have been the only
one in this module, so `evm/keccak.go` carries Keccak-f[1600] and the sponge. It
is checked against published vectors, including the `transfer(address,uint256)`
selector that `evm-abi-lab` also computes, which makes the two repos agree on a
number neither one owns.

`SHA3` costs 30 gas plus 6 per word hashed, plus the memory expansion, which is
the mainnet schedule for it.

## Running bytecode without writing Go

```
go run ./cmd/evmrun -code 600260030160005260206000f3
go run ./cmd/evmrun -code-file runtime.hex -data 0xa9059cbb... -gas 100000 -json
go run ./cmd/evmrun -code-file runtime.hex -world world.json -address 0xaa...aa
```

`-world` takes a JSON object keyed by address, each value `{"code": "0x...",
"balance": "0x...", "storage": {"0x0": "0x1"}}`, so a call into another contract
can be set up without a test file. The output is the return data, gas used, steps,
storage, logs and, when something failed, the reason; `-json` gives the same thing
as one object. The command exits non-zero on a fault, so it works in a shell
pipeline.

## Calls, and the state they run against

A call needs something to call. `evm.World` is that something: a map of accounts,
each with code, storage and a balance, and nothing else. It is copied on the way
in, so the caller's world is never mutated, and the post-state comes back on the
result.

```go
world := evm.NewWorld()
world.SetCode(callee, calleeBytecode)
world.SetBalance(caller, big.NewInt(1_000))

res := evm.Execute(evm.Config{
    Code:     bytecode,     // the contract's deployed code
    Calldata: calldata,     // the message data, selector included
    Gas:      100_000,
    Address:  callerAddress,
    World:    world,
})
res.Return    // return data
res.Storage   // this frame's storage after the call
res.World     // every account's state after the call, callees included
res.GasUsed
```

`CALL` runs the callee's code in a new frame, writes the return data into the
caller's memory and pushes 1 or 0. `STATICCALL` sets a flag that makes `SSTORE`,
`LOG` and value transfer fail inside the callee. `DELEGATECALL` runs the callee's
code with the caller's address, storage and `msg.sender`, which is why the two
frames share one set of storage slots: a revert in the callee rolls back only the
callee's writes, through a snapshot taken when the frame starts.

Gas forwarding follows EIP-150: the callee gets at most all but a 64th of what is
left, capped by the gas operand, plus the 2300 stipend on a value transfer. Unused
gas comes back; a fault in the callee consumes everything it was given.

## Limits, plainly

- Two of the ten precompiles are missing: `ecpairing` at 0x08 and point
  evaluation at 0x0a. The alt_bn128 point arithmetic (`ecadd`, `ecmul`) is done
  and documented in `docs/bn254.md`. `ecrecover` and `ripemd160` work and
  are checked against a real mainnet transaction and the published RIPEMD-160
  vectors, so signature checking in a contract does run here.
- A create that would deploy more than 24576 bytes of code, or code starting
  with `0xEF`, fails and consumes its gas: EIP-170 and EIP-3541. The failing
  create ends the frame here rather than returning zero to the caller with the
  forwarded gas spent, which is a small difference from mainnet and is written
  down rather than hidden.
- `SELFDESTRUCT` deletes the account, which is the behaviour before EIP-6780. A
  contract destroyed and recreated in one transaction keeps its address and
  storage on mainnet since that EIP, and this interpreter does not model a
  transaction, so it cannot tell the two cases apart.
- Gas for a call and for account access follows EIP-2929: 2600 the first time an
  address is touched, 100 after that, plus 9000 on a value transfer. The 63/64
  forwarding rule and the 2300 stipend are implemented.
- A transaction here is a single call: there is no base fee, no calldata cost and
  no access list, so the total is an execution total and not a mainnet bill.
- Storage is a flat map of slots, so a mapping's slot has to be computed by the
  caller: `SHA3` works, but nothing here knows a contract's storage layout.
- Storage is a map of 32-byte slots held in memory. The original value of each
  slot is tracked for gas, but there is no trie, so nothing here produces a state
  root.
- Gas is exact for the opcodes whose costs are pinned in `evm/gas.go` and
  approximate for storage, as above.
- The EIP-170 size limit, the EIP-3541 `0xEF` rule and the EIP-3860 init-code
  limit and word cost are all enforced on a create.
- Single-threaded, one call at a time, no state trie, no block context.

The point of the repo is the part that is done and checked. The list above is
what a reader should hold against it.

## Layout

```
evm/stack.go      the 1024-deep operand stack, top-first access
evm/memory.go     byte-addressable memory that grows in words
evm/gas.go        the schedule, with the memory formula written out
evm/access.go     the warm/cold set, the original slot values and the refund counter
evm/keccak.go     Keccak-256 (not SHA3-256: the padding differs)
evm/world.go      accounts: code, storage, balance, nonce
evm/rlp.go        RLP encode and decode, canonical form enforced
evm/tx.go         transaction decoding, signing hash and sender recovery
evm/precompile.go ecrecover, SHA-256, RIPEMD-160, identity, modexp and blake2f
evm/blake2.go     the BLAKE2b compression function, and the 0x09 precompile
evm/bn254.go      alt_bn128 point arithmetic for the 0x06 and 0x07 precompiles
evm/blake2b.go    BLAKE2b-512 built on the same compression function
evm/ripemd160.go  RIPEMD-160, written out rather than imported
evm/secp256k1.go  the curve arithmetic ecrecover needs, and recovery itself
cmd/evmrun/       a command that runs bytecode and prints the result
cmd/txinfo/       a command that decodes a raw transaction and names its sender
cmd/vmtests/      a command that runs the official VMTests fixtures
evm/interp.go     the interpreter loop and every opcode
evm/interp_test.go   unit tests, including a hand-assembled loop
evm/vectors_test.go  the ethereum/tests-shaped vector runner
tests/vectors/vm/    the vector files
tools/genvectors/    rewrites the gas fields of the vectors from this interpreter
```

## License

MIT. See `LICENSE`.
