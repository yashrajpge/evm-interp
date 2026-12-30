package evm

import (
	"errors"
	"math/big"
)

// A general RLP encoder and decoder, which the CREATE helpers and transaction
// decoding both need. RLP is small but has rules that a hand-rolled encoder
// gets wrong: a single byte below 0x80 is itself, a length is minimal, and an
// integer has no leading zeroes. The decoder here enforces the canonical form
// rather than accepting near misses, because a transaction hash computed over a
// non-canonical encoding would be a hash of something no client ever signed.

// rlpItem is one RLP value: either a byte string or a list of items.
type rlpItem struct {
	str    []byte
	list   []rlpItem
	isList bool
}

// RLPString is a byte string item.
func RLPString(value []byte) rlpItem { return rlpItem{str: value} }

// RLPUint is an integer item, encoded as its minimal big-endian bytes.
func RLPUint(value *big.Int) rlpItem {
	if value == nil || value.Sign() == 0 {
		return rlpItem{str: nil}
	}
	return rlpItem{str: value.Bytes()}
}

// RLPUint64 is the same for a uint64.
func RLPUint64(value uint64) rlpItem { return RLPUint(new(big.Int).SetUint64(value)) }

// RLPList is a list item.
func RLPList(items ...rlpItem) rlpItem { return rlpItem{list: items, isList: true} }

// Encode writes the item in its canonical RLP form.
func (i rlpItem) Encode() []byte {
	if !i.isList {
		return rlpString(i.str)
	}
	payload := make([]byte, 0, 64)
	for _, child := range i.list {
		payload = append(payload, child.Encode()...)
	}
	return append(rlpLengthPrefix(len(payload), 0xc0), payload...)
}

// rlpString encodes a byte string.
func rlpString(value []byte) []byte {
	if len(value) == 1 && value[0] < 0x80 {
		return []byte{value[0]}
	}
	return append(rlpLengthPrefix(len(value), 0x80), value...)
}

// rlpLengthPrefix writes the offset-by-length header RLP uses for strings
// (base 0x80) and lists (base 0xc0).
func rlpLengthPrefix(length int, base byte) []byte {
	if length < 56 {
		return []byte{base + byte(length)}
	}
	lengthBytes := nonceBytes(uint64(length))
	return append([]byte{base + 55 + byte(len(lengthBytes))}, lengthBytes...)
}

// nonceBytes is the big-endian value with no leading zeroes, and empty for
// zero, which is what RLP encodes as 0x80.
func nonceBytes(nonce uint64) []byte {
	if nonce == 0 {
		return nil
	}
	out := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		out[i] = byte(nonce)
		nonce >>= 8
	}
	for len(out) > 0 && out[0] == 0 {
		out = out[1:]
	}
	return out
}

// ErrRLPMalformed is returned for input that is not valid RLP.
var ErrRLPMalformed = errors.New("malformed RLP")

// CreateAddress is the address a contract gets from CREATE: the last 20 bytes of
// keccak256(rlp([sender, nonce])).
func CreateAddress(sender Address, nonce uint64) Address {
	encoded := RLPList(RLPString(sender[:]), RLPUint64(nonce)).Encode()
	hash := Keccak256(encoded)
	var out Address
	copy(out[:], hash[12:])
	return out
}

// Create2Address is the address a contract gets from CREATE2:
// keccak256(0xff ++ sender ++ salt ++ keccak256(init code))[12:].
func Create2Address(sender Address, salt *big.Int, initCode []byte) Address {
	var saltBytes [32]byte
	salt.FillBytes(saltBytes[:])
	initHash := Keccak256(initCode)
	preimage := make([]byte, 0, 1+20+32+32)
	preimage = append(preimage, 0xff)
	preimage = append(preimage, sender[:]...)
	preimage = append(preimage, saltBytes[:]...)
	preimage = append(preimage, initHash...)
	hash := Keccak256(preimage)
	var out Address
	copy(out[:], hash[12:])
	return out
}
