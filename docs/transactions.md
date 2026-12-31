# Transactions

The interpreter executes bytecode; a transaction is what carries that bytecode to
the chain and says who paid for it. `evm/tx.go` decodes one, and the reason it is
here rather than in a separate project is that the answer to "who signed this" is
the ecrecover precompile, which this repository already has.

## What it decodes

Three encodings, which are the three a node sees on mainnet:

| Type | Encoding | Fields |
| --- | --- | --- |
| none | a bare RLP list of nine | nonce, gas price, gas, to, value, data, v, r, s |
| `0x01` | EIP-2930: type byte then an eight-field list | chain id, nonce, gas price, gas, to, value, data, access list |
| `0x02` | EIP-1559: type byte then a nine-field list | chain id, nonce, priority fee, fee cap, gas, to, value, data, access list |

A recipient of twenty bytes is an address; an empty recipient is a contract
creation. The access list is a list of `[address, [storage keys]]` pairs, decoded
in full, and `Config.AccessList` warms those entries before the first opcode runs,
which is what EIP-2930 is for.

## The signing hash

The hash a sender signs is the transaction with its signature removed:

- legacy, before EIP-155: `keccak256(rlp([nonce, gasPrice, gas, to, value, data]))`
- legacy, after EIP-155: the same six fields followed by `chainId, 0, 0`, which is
  what makes a signature valid on one chain and not another. `v` carries the chain
  id: `v = 35 + 2 * chainId + parity`.
- typed: `keccak256(type || rlp([...fields..., accessList]))`, with the type byte
  outside the RLP. Getting that byte's position wrong is the mistake that produces
  a plausible hash that recovers to nobody.

`Transaction.Sender` recovers the address from that hash and the signature, using
the same secp256k1 code the precompile uses.

## How it is checked

Against real transactions, which is the only kind of check that catches a decoder
that is self-consistently wrong:

- `0x7dc5828e...0552`, block `0x1981451`: legacy, EIP-155 (`v = 37`, chain id 1).
  Decoding and re-encoding reproduces the bytes exactly, the hash matches the
  published transaction hash, and the recovered sender matches the one the network
  reports.
- `0x4d9c513d...c7f9`, block `0x196894b`: type 2. Same three checks, plus the
  signing hash is the value the ecrecover tests already use, which ties the
  decoder to the precompile.
- `0xfbe52755...270e`: a contract creation. Decoding it, recovering the sender
  and deriving the address with `CreateAddress(sender, nonce)` reproduces the
  contract the network recorded, `0xd5bff81c...bb40`, which checks the decoder,
  the RLP encoder and the address derivation against one outside result.

`cmd/txinfo` prints the same fields for any raw transaction, so the check can be
repeated by hand:

```
go run ./cmd/txinfo 0x02f90193...
```

## What it does not do

- No blob transactions (EIP-4844, type `0x03`) and no type `0x04`.
- The low-s rule from EIP-2 is enforced: a malleated signature is refused with
  `ErrSignatureMalleable` rather than recovering to a sender mainnet would not
  accept. `Validate` also refuses a gas limit below the intrinsic cost and a type
  this package does not decode.
- No signature validity beyond recovery: the decoder does not check the sender's
  balance or nonce, because it has no state to check them against.
- Intrinsic gas is computed (`Transaction.IntrinsicGas`: 21000 base, 16 or 4 a
  calldata byte, 2400 an access-list address and 1900 a key, plus 32000 and the
  init-code words for a creation) but the interpreter does not charge it: a call
  here starts with whatever gas the caller gives it.
- The access list is warmed but its intrinsic gas cost is not charged: this
  interpreter has no transaction-level gas accounting at all, so there is nothing
  to charge it in.
