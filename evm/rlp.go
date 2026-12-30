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

// Bytes returns the item's byte string, and an error if it is a list.
func (i rlpItem) Bytes() ([]byte, error) {
	if i.isList {
		return nil, ErrRLPMalformed
	}
	return i.str, nil
}

// Uint reads the item as an integer, rejecting a non-minimal encoding: RLP
// integers carry no leading zero byte, and a decoder that accepts them would
// compute a different hash than the one that was signed.
func (i rlpItem) Uint() (*big.Int, error) {
	if i.isList {
		return nil, ErrRLPMalformed
	}
	if len(i.str) > 0 && i.str[0] == 0 {
		return nil, ErrRLPMalformed
	}
	return new(big.Int).SetBytes(i.str), nil
}

// Uint64 is Uint with a range check.
func (i rlpItem) Uint64() (uint64, error) {
	value, err := i.Uint()
	if err != nil {
		return 0, err
	}
	if !value.IsUint64() {
		return 0, ErrRLPMalformed
	}
	return value.Uint64(), nil
}

// Items returns the item's list, and an error if it is a byte string.
func (i rlpItem) Items() ([]rlpItem, error) {
	if !i.isList {
		return nil, ErrRLPMalformed
	}
	return i.list, nil
}

// RLPDecode reads exactly one item from data. Leftover bytes are an error: a
// transaction with trailing bytes is not the transaction it claims to be.
func RLPDecode(data []byte) (rlpItem, error) {
	item, rest, err := rlpDecodeOne(data)
	if err != nil {
		return rlpItem{}, err
	}
	if len(rest) != 0 {
		return rlpItem{}, ErrRLPMalformed
	}
	return item, nil
}

// rlpDecodeOne reads one item and returns it with the bytes that follow.
func rlpDecodeOne(data []byte) (rlpItem, []byte, error) {
	if len(data) == 0 {
		return rlpItem{}, nil, ErrRLPMalformed
	}
	prefix := data[0]
	switch {
	case prefix < 0x80:
		return rlpItem{str: data[:1]}, data[1:], nil

	case prefix <= 0xb7: // short string, up to 55 bytes
		length := int(prefix - 0x80)
		if len(data) < 1+length {
			return rlpItem{}, nil, ErrRLPMalformed
		}
		body := data[1 : 1+length]
		// A single byte below 0x80 must be encoded as itself.
		if length == 1 && body[0] < 0x80 {
			return rlpItem{}, nil, ErrRLPMalformed
		}
		return rlpItem{str: body}, data[1+length:], nil

	case prefix <= 0xbf: // long string
		length, rest, err := rlpReadLength(data[1:], int(prefix-0xb7))
		if err != nil {
			return rlpItem{}, nil, err
		}
		if length < 56 || len(rest) < length {
			return rlpItem{}, nil, ErrRLPMalformed
		}
		return rlpItem{str: rest[:length]}, rest[length:], nil

	case prefix <= 0xf7: // short list
		length := int(prefix - 0xc0)
		if len(data) < 1+length {
			return rlpItem{}, nil, ErrRLPMalformed
		}
		items, err := rlpDecodeAll(data[1 : 1+length])
		if err != nil {
			return rlpItem{}, nil, err
		}
		return rlpItem{list: items, isList: true}, data[1+length:], nil

	default: // long list
		length, rest, err := rlpReadLength(data[1:], int(prefix-0xf7))
		if err != nil {
			return rlpItem{}, nil, err
		}
		if length < 56 || len(rest) < length {
			return rlpItem{}, nil, ErrRLPMalformed
		}
		items, err := rlpDecodeAll(rest[:length])
		if err != nil {
			return rlpItem{}, nil, err
		}
		return rlpItem{list: items, isList: true}, rest[length:], nil
	}
}

// rlpReadLength reads a length written in size bytes, rejecting a leading zero
// byte and a length that could have been written shorter.
func rlpReadLength(data []byte, size int) (int, []byte, error) {
	if size == 0 || len(data) < size || data[0] == 0 {
		return 0, nil, ErrRLPMalformed
	}
	length := 0
	for _, b := range data[:size] {
		length = length<<8 | int(b)
	}
	if length < 56 {
		return 0, nil, ErrRLPMalformed
	}
	return length, data[size:], nil
}

// rlpDecodeAll reads every item in a payload, which is what a list body is.
func rlpDecodeAll(data []byte) ([]rlpItem, error) {
	var items []rlpItem
	for len(data) > 0 {
		item, rest, err := rlpDecodeOne(data)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
		data = rest
	}
	return items, nil
}
