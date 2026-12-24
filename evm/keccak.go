package evm

import "math/bits"

// Keccak-256, the hash the EVM calls SHA3. It is not SHA3-256: Ethereum froze
// the padding before NIST changed it, so this pads with 0x01 (not 0x06) and the
// two functions give different answers for the same input.
//
// Implemented here rather than imported because the standard library has
// SHA3-256 and not Keccak-256, and a dependency for one permutation would be
// the only one in this module.

// rate is the sponge rate in bytes for a 256-bit output: 1088 bits.
const rate = 136

// roundConstants are the iota round constants of Keccak-f[1600].
var roundConstants = [24]uint64{
	0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
	0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
	0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
	0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

// rotationOffsets are the rho offsets, indexed by lane.
var rotationOffsets = [25]uint{
	0, 1, 62, 28, 27,
	36, 44, 6, 55, 20,
	3, 10, 43, 25, 39,
	41, 45, 15, 21, 8,
	18, 2, 61, 56, 14,
}

// keccakF1600 applies the permutation to 25 lanes in place.
func keccakF1600(state *[25]uint64) {
	for round := 0; round < 24; round++ {
		// Theta
		var c [5]uint64
		for x := 0; x < 5; x++ {
			c[x] = state[x] ^ state[x+5] ^ state[x+10] ^ state[x+15] ^ state[x+20]
		}
		var d [5]uint64
		for x := 0; x < 5; x++ {
			d[x] = c[(x+4)%5] ^ bits.RotateLeft64(c[(x+1)%5], 1)
		}
		for x := 0; x < 5; x++ {
			for y := 0; y < 5; y++ {
				state[x+5*y] ^= d[x]
			}
		}
		// Rho and pi
		var b [25]uint64
		for x := 0; x < 5; x++ {
			for y := 0; y < 5; y++ {
				index := x + 5*y
				b[y+5*((2*x+3*y)%5)] = bits.RotateLeft64(state[index], int(rotationOffsets[index]))
			}
		}
		// Chi
		for x := 0; x < 5; x++ {
			for y := 0; y < 5; y++ {
				state[x+5*y] = b[x+5*y] ^ (^b[(x+1)%5+5*y] & b[(x+2)%5+5*y])
			}
		}
		// Iota
		state[0] ^= roundConstants[round]
	}
}

// Keccak256 returns the 32-byte Keccak-256 hash of data.
func Keccak256(data []byte) []byte {
	var state [25]uint64
	// Absorb full blocks.
	for len(data) >= rate {
		for i := 0; i < rate/8; i++ {
			state[i] ^= uint64(data[i*8]) | uint64(data[i*8+1])<<8 | uint64(data[i*8+2])<<16 |
				uint64(data[i*8+3])<<24 | uint64(data[i*8+4])<<32 | uint64(data[i*8+5])<<40 |
				uint64(data[i*8+6])<<48 | uint64(data[i*8+7])<<56
		}
		keccakF1600(&state)
		data = data[rate:]
	}
	// Pad the last block: 0x01 ... 0x80, which is Keccak's padding, not SHA3's.
	var block [rate]byte
	copy(block[:], data)
	block[len(data)] ^= 0x01
	block[rate-1] ^= 0x80
	for i := 0; i < rate/8; i++ {
		state[i] ^= uint64(block[i*8]) | uint64(block[i*8+1])<<8 | uint64(block[i*8+2])<<16 |
			uint64(block[i*8+3])<<24 | uint64(block[i*8+4])<<32 | uint64(block[i*8+5])<<40 |
			uint64(block[i*8+6])<<48 | uint64(block[i*8+7])<<56
	}
	keccakF1600(&state)
	// Squeeze 32 bytes: the rate is far larger than the output.
	out := make([]byte, 32)
	for i := 0; i < 4; i++ {
		word := state[i]
		for b := 0; b < 8; b++ {
			out[i*8+b] = byte(word >> (8 * b))
		}
	}
	return out
}
