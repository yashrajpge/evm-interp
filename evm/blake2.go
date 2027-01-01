package evm

import (
	"encoding/binary"
	"math/bits"
)

// The BLAKE2b compression function, which the precompile at address 0x09 runs
// directly. It is the F function from RFC 7693 with the round count as a
// parameter: the precompile's input is the whole state, not a message, so this
// is not a hash function here, it is one step of one.
//
// The input layout, 213 bytes exactly:
//
//	rounds  4 bytes, big-endian
//	h      64 bytes, eight 64-bit words little-endian
//	m     128 bytes, sixteen 64-bit words little-endian
//	t      16 bytes, two 64-bit counters little-endian
//	f       1 byte, 0 or 1: whether this is the last block
//
// and the output is the new h, 64 bytes.

// blake2bIV is the same eight words SHA-512 starts from: the fractional parts of
// the square roots of the first eight primes.
var blake2bIV = [8]uint64{
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

// blake2bSigma is the message schedule: ten permutations of the sixteen words,
// reused when there are more than ten rounds.
var blake2bSigma = [10][16]byte{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
}

// blake2bMix is the G function: the quarter round BLAKE2b applies four times in
// each of the eight columns and diagonals of a round.
func blake2bMix(a, b, c, d, x, y uint64) (uint64, uint64, uint64, uint64) {
	a += b + x
	d = bits.RotateLeft64(d^a, -32)
	c += d
	b = bits.RotateLeft64(b^c, -24)
	a += b + y
	d = bits.RotateLeft64(d^a, -16)
	c += d
	b = bits.RotateLeft64(b^c, -63)
	return a, b, c, d
}

// blake2bCompress runs rounds of F over the state h with message block m, the
// byte counters t and the final-block flag f, returning the new h.
func blake2bCompress(h *[8]uint64, m *[16]uint64, t [2]uint64, f bool, rounds uint32) {
	var v [16]uint64
	copy(v[:8], h[:])
	copy(v[8:], blake2bIV[:])
	v[12] ^= t[0]
	v[13] ^= t[1]
	if f {
		v[14] = ^v[14]
	}

	for r := uint32(0); r < rounds; r++ {
		s := blake2bSigma[r%10]
		v[0], v[4], v[8], v[12] = blake2bMix(v[0], v[4], v[8], v[12], m[s[0]], m[s[1]])
		v[1], v[5], v[9], v[13] = blake2bMix(v[1], v[5], v[9], v[13], m[s[2]], m[s[3]])
		v[2], v[6], v[10], v[14] = blake2bMix(v[2], v[6], v[10], v[14], m[s[4]], m[s[5]])
		v[3], v[7], v[11], v[15] = blake2bMix(v[3], v[7], v[11], v[15], m[s[6]], m[s[7]])
		v[0], v[5], v[10], v[15] = blake2bMix(v[0], v[5], v[10], v[15], m[s[8]], m[s[9]])
		v[1], v[6], v[11], v[12] = blake2bMix(v[1], v[6], v[11], v[12], m[s[10]], m[s[11]])
		v[2], v[7], v[8], v[13] = blake2bMix(v[2], v[7], v[8], v[13], m[s[12]], m[s[13]])
		v[3], v[4], v[9], v[14] = blake2bMix(v[3], v[4], v[9], v[14], m[s[14]], m[s[15]])
	}

	for i := 0; i < 8; i++ {
		h[i] ^= v[i] ^ v[i+8]
	}
}

// ErrBlake2FInput is returned for input that is not 213 bytes, or whose final
// block flag is neither 0 nor 1.
type blake2fError string

func (e blake2fError) Error() string { return string(e) }

const (
	errBlake2FInputLength = blake2fError("input length for BLAKE2 F precompile should be exactly 213 bytes")
	errBlake2FFlag        = blake2fError("incorrect final block indicator flag")
)

// blake2f runs the precompile: it validates the input, decompresses the state,
// runs the rounds and returns the new state as 64 bytes.
func blake2f(input []byte) ([]byte, error) {
	if len(input) != 213 {
		return nil, errBlake2FInputLength
	}
	rounds := binary.BigEndian.Uint32(input[0:4])
	var h [8]uint64
	for i := 0; i < 8; i++ {
		h[i] = binary.LittleEndian.Uint64(input[4+i*8 : 12+i*8])
	}
	var m [16]uint64
	for i := 0; i < 16; i++ {
		m[i] = binary.LittleEndian.Uint64(input[68+i*8 : 76+i*8])
	}
	t := [2]uint64{
		binary.LittleEndian.Uint64(input[196:204]),
		binary.LittleEndian.Uint64(input[204:212]),
	}
	var final bool
	switch input[212] {
	case 0:
		final = false
	case 1:
		final = true
	default:
		return nil, errBlake2FFlag
	}

	blake2bCompress(&h, &m, t, final, rounds)

	out := make([]byte, 64)
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint64(out[i*8:], h[i])
	}
	return out, nil
}
