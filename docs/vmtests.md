# The official VMTests

The interpreter's own tests are written here, by hand, and a hand-written test
only checks what its author thought of. `cmd/vmtests` runs the fixtures from the
Ethereum test suite instead, so the claim in the README is checked against
something nobody here wrote.

## Which tests, pinned

The VMTests format is legacy: it covers Constantinople and nothing later.

| Repository | Commit | What it has |
| --- | --- | --- |
| `ethereum/tests` | `c67e485ff8b5be9abc8ad15345ec21aa22e290d9` | no `VMTests` directory any more: BlockchainTests, GeneralStateTests, EOFTests and the rest |
| `ethereum/legacytests` | `1f581b8ccdc4c63acf5f2c5c1b155c690c32a8eb` | `Constantinople/VMTests`, the newest fork this format covers |

```sh
git clone https://github.com/ethereum/legacytests
go run ./cmd/vmtests -dir legacytests/Constantinople/VMTests
go run ./cmd/vmtests -dir legacytests/Constantinople/VMTests -no-gas   # semantics only
```

## How the counts are split

Three outcomes, kept apart on purpose:

- **passed** - output, post state and gas remaining all match.
- **gas differs** - output and post state match, the gas remaining does not.
- **skipped** - the case has a non-empty `callcreates` (this interpreter does not
  record calls) or an empty `post` (an expected-failure case, which needs a
  failure rule this interpreter does not model yet).

A gas difference is not called a pass and not called a failure, because it is
neither: the fixtures are priced for Constantinople (a storage read is 200 gas, a
write follows EIP-1283) and this interpreter charges a Berlin/London schedule (a
cold storage read is 2100, writes follow EIP-2200 with EIP-3529 refunds). Until
the schedule can be pinned to a fork, the honest report is the split.

## The first run

At the commit above, over 609 fixtures:

```
cases: 67 passed, 437 gas differs, 0 failed, 105 skipped
```

Every case that can run here produces the right output and the right post state.
The suite also found two bugs on its first run, one in the interpreter and one in
the harness:

- `MSIZE` was not a multiple of 32, because memory grew to fit the last byte
  rather than the last word. Two `RETURN`-size cases failed for the same reason.
- `GASPRICE` returned zero in the harness, because the runner was not passing the
  fixture's `gasPrice`. That one was the harness, not the interpreter.

The regression test for the first is `TestMSIZEIsAMultipleOf32` in
`evm/interp_test.go`.
