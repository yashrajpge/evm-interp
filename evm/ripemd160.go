package evm

import "math/bits"

// RIPEMD-160, as specified in Dobbertin, Bosselaers and Preneel's 1996 paper.
// The precompile at address 0x03 uses it. Like Keccak-256 here, it is written
// out rather than imported, so the repository keeps no dependencies.
//
// The design is two parallel lines of 80 steps each over the same message
// block: the left line and the right line use different constants, different
// word orders and different rotation amounts, and the final state combines
// both. The lines are interleaved in the loop because each step of one line
// depends only on its own registers.

// ripemd160LeftWord and its right-hand twin are the message word each step
// reads, in order.
var ripemd160LeftWord = [80]int{
	0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
	7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
	3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
	1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
	4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
}

var ripemd160RightWord = [80]int{
	5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
	6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
	15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
	8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
	12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
}

var ripemd160LeftShift = [80]int{
	11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
	7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
	11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
	11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
	9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
}

var ripemd160RightShift = [80]int{
	8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
	9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
	9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
	15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
	8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
}

// ripemd160LeftConstant and ripemd160RightConstant are the added constants for
// each of the five rounds.
var ripemd160LeftConstant = [5]uint32{0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e}
var ripemd160RightConstant = [5]uint32{0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000}

// ripemd160Function is the round function, chosen by round number.
func ripemd160Function(round int, x, y, z uint32) uint32 {
	switch round {
	case 0:
		return x ^ y ^ z
	case 1:
		return (x & y) | (^x & z)
	case 2:
		return (x | ^y) ^ z
	case 3:
		return (x & z) | (y & ^z)
	default:
		return x ^ (y | ^z)
	}
}

// ripemd160Block compresses one 64-byte block into the state.
func ripemd160Block(state *[5]uint32, block []byte) {
	var x [16]uint32
	for i := 0; i < 16; i++ {
		x[i] = uint32(block[i*4]) | uint32(block[i*4+1])<<8 | uint32(block[i*4+2])<<16 | uint32(block[i*4+3])<<24
	}

	al, bl, cl, dl, el := state[0], state[1], state[2], state[3], state[4]
	ar, br, cr, dr, er := state[0], state[1], state[2], state[3], state[4]

	for j := 0; j < 80; j++ {
		round := j / 16

		t := bits.RotateLeft32(al+ripemd160Function(round, bl, cl, dl)+x[ripemd160LeftWord[j]]+ripemd160LeftConstant[round], ripemd160LeftShift[j]) + el
		al, el, dl, cl, bl = el, dl, bits.RotateLeft32(cl, 10), bl, t

		t = bits.RotateLeft32(ar+ripemd160Function(4-round, br, cr, dr)+x[ripemd160RightWord[j]]+ripemd160RightConstant[round], ripemd160RightShift[j]) + er
		ar, er, dr, cr, br = er, dr, bits.RotateLeft32(cr, 10), br, t
	}

	t := state[1] + cl + dr
	state[1] = state[2] + dl + er
	state[2] = state[3] + el + ar
	state[3] = state[4] + al + br
	state[4] = state[0] + bl + cr
	state[0] = t
}

// ripemd160Sum returns the 20-byte RIPEMD-160 digest of data.
func ripemd160Sum(data []byte) [20]byte {
	state := [5]uint32{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0}

	full := len(data) / 64 * 64
	for offset := 0; offset < full; offset += 64 {
		ripemd160Block(&state, data[offset:offset+64])
	}

	// The tail is padded like MD4: 0x80, zeros, then the length in bits as a
	// little-endian 64-bit number.
	tail := make([]byte, 0, 128)
	tail = append(tail, data[full:]...)
	tail = append(tail, 0x80)
	for len(tail)%64 != 56 {
		tail = append(tail, 0)
	}
	bitLength := uint64(len(data)) * 8
	for i := 0; i < 8; i++ {
		tail = append(tail, byte(bitLength>>(8*i)))
	}
	for offset := 0; offset < len(tail); offset += 64 {
		ripemd160Block(&state, tail[offset:offset+64])
	}

	var out [20]byte
	for i, word := range state {
		out[i*4] = byte(word)
		out[i*4+1] = byte(word >> 8)
		out[i*4+2] = byte(word >> 16)
		out[i*4+3] = byte(word >> 24)
	}
	return out
}
