package evm

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
)

// Precompiles are the addresses 0x01..0x0a, where a call runs built-in code
// instead of bytecode. Six of the ten are implemented here: ecrecover, SHA-256,
// RIPEMD-160, the identity copy, modular exponentiation and BLAKE2F. The rest
// say so rather than returning a wrong answer.
var (
	ErrPrecompileNotImplemented = errors.New("precompile not implemented")
	ErrPrecompileOutOfGas       = errors.New("precompile out of gas")
	// ErrPrecompileInput is a malformed or out-of-range input: a point that is
	// not on the curve, or a length the precompile does not accept.
	ErrPrecompileInput = errors.New("precompile input is not valid")
)

// PrecompileAddress returns the precompile number at an address, or 0 when the
// address is not one of the nine.
func PrecompileAddress(address Address) int {
	for _, b := range address[:19] {
		if b != 0 {
			return 0
		}
	}
	if address[19] >= 1 && address[19] <= 9 {
		return int(address[19])
	}
	return 0
}

// precompileGas is the cost of a precompile call, in the mainnet schedule for
// the three that are implemented.
func precompileGas(number int, input []byte) uint64 {
	words := uint64((len(input) + 31) / 32)
	switch number {
	case 1: // ecrecover: 3000 flat
		return 3000
	case 2: // SHA-256
		return 60 + 12*words
	case 3: // RIPEMD-160
		return 600 + 120*words
	case 4: // identity
		return 15 + 3*words
	case 5: // modexp: a flat floor rather than EIP-2565's per-operation pricing
		return 200 + 3*words
	case 6: // ecadd: EIP-1108's price
		return 150
	case 7: // ecmul: EIP-1108's price
		return 6000
	case 9: // BLAKE2F: one gas a round, with the round count in the first word
		if len(input) < 4 {
			return 0
		}
		return uint64(binary.BigEndian.Uint32(input[0:4]))
	}
	return 0
}

// runPrecompile executes a precompile and returns its output. A number that is
// not implemented comes back as an error rather than as empty output, so a call
// that depended on it fails instead of silently succeeding.
func runPrecompile(number int, input []byte, gas uint64) ([]byte, error) {
	cost := precompileGas(number, input)
	if cost > gas {
		return nil, ErrPrecompileOutOfGas
	}
	switch number {
	case 1:
		return ecrecover(input), nil
	case 2:
		sum := sha256.Sum256(input)
		return sum[:], nil
	case 3:
		// RIPEMD-160 produces 20 bytes; the precompile returns them
		// left-padded to a full word, which is the one thing about it that is
		// easy to get wrong.
		sum := ripemd160Sum(input)
		out := make([]byte, 32)
		copy(out[12:], sum[:])
		return out, nil
	case 4:
		return append([]byte(nil), input...), nil
	case 5:
		return modexp(input), nil
	case 6:
		return bn254Ecadd(input)
	case 7:
		return bn254Ecmul(input)
	case 9:
		return blake2f(input)
	}
	return nil, ErrPrecompileNotImplemented
}

// ecrecover reads hash, v, r and s from four 32-byte words and returns the
// signing address, left-padded to a word. A signature that does not recover
// returns empty output, which is what mainnet does: the call succeeds and the
// caller sees nothing.
func ecrecover(input []byte) []byte {
	word := func(index int) []byte {
		start := index * 32
		out := make([]byte, 32)
		if start < len(input) {
			copy(out, input[start:])
		}
		return out
	}
	hash := word(0)
	v := new(big.Int).SetBytes(word(1))
	r := new(big.Int).SetBytes(word(2))
	s := new(big.Int).SetBytes(word(3))
	if !v.IsUint64() {
		return nil
	}
	// v is 27 or 28 in the usual encoding, and 0 or 1 in some clients.
	recoveryID := int(v.Uint64())
	if recoveryID == 27 || recoveryID == 28 {
		recoveryID -= 27
	}
	address := recoverAddress(hash, recoveryID, r, s)
	if address == nil {
		return nil
	}
	out := make([]byte, 32)
	copy(out[12:], address[:])
	return out
}

// modexp implements the modular exponentiation precompile: input is three
// 32-byte lengths followed by base, exponent and modulus. The exponent is read
// as a big-endian integer of the declared length, which is the one piece of the
// format that is easy to get wrong.
func modexp(input []byte) []byte {
	read := func(offset int) *big.Int {
		if offset+32 > len(input) {
			return new(big.Int)
		}
		return new(big.Int).SetBytes(input[offset : offset+32])
	}
	baseLen := read(0)
	expLen := read(32)
	modLen := read(64)
	if !baseLen.IsUint64() || !expLen.IsUint64() || !modLen.IsUint64() {
		return nil
	}
	base := new(big.Int)
	exp := new(big.Int)
	mod := new(big.Int)
	offset := 96
	take := func(length uint64) []byte {
		if uint64(offset) >= uint64(len(input)) {
			return nil
		}
		end := offset + int(length)
		if end > len(input) {
			end = len(input)
		}
		chunk := input[offset:end]
		offset = end
		return chunk
	}
	base.SetBytes(take(baseLen.Uint64()))
	exp.SetBytes(take(expLen.Uint64()))
	mod.SetBytes(take(modLen.Uint64()))
	length := int(modLen.Uint64())
	if length == 0 {
		return nil
	}
	if mod.Sign() == 0 {
		return make([]byte, length)
	}
	result := new(big.Int).Exp(base, exp, mod)
	out := make([]byte, length)
	result.FillBytes(out)
	return out
}
