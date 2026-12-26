package evm

import "math/big"

// rlpEncodeAddressAndNonce is the RLP the EVM uses to derive a CREATE address:
// the sender and its nonce, as a two-item list.
//
// Only the shapes this needs are implemented. A general RLP encoder would be a
// bigger piece of code than the one caller wants, and the README says this is a
// CREATE helper rather than an RLP implementation.
func rlpEncodeAddressAndNonce(sender Address, nonce uint64) []byte {
	addressItem := rlpString(sender[:])
	nonceItem := rlpString(nonceBytes(nonce))
	payload := append(addressItem, nonceItem...)
	return append(rlpLengthPrefix(len(payload), 0xc0), payload...)
}

// nonceBytes is the big-endian nonce with no leading zeroes, and empty for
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

// CreateAddress is the address a contract gets from CREATE: the last 20 bytes of
// keccak256(rlp([sender, nonce])).
func CreateAddress(sender Address, nonce uint64) Address {
	hash := Keccak256(rlpEncodeAddressAndNonce(sender, nonce))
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
