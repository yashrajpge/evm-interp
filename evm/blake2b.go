package evm

import "encoding/binary"

// BLAKE2b-512, built on the compression function the precompile runs. The
// precompile takes the state as input and never hashes a message, so this is the
// other half: the same F function driven the way RFC 7693 drives it.
//
// It is here for two reasons. It makes the compression function checkable against
// an outside implementation - the digests in the test come from Python's hashlib,
// not from this repository - and a hash function with no dependencies is useful
// on its own.

// blake2bSum returns the 64-byte BLAKE2b-512 digest of data.
func blake2bSum(data []byte) [64]byte {
	h := blake2bIV
	// The parameter block for an unkeyed 64-byte digest: digest length, key
	// length 0, fanout 1, depth 1.
	h[0] ^= 0x01010000 ^ 64

	var counter [2]uint64
	// Every block but the last is compressed with the final flag clear. A
	// message that is an exact multiple of 128 bytes still gets a final block,
	// which is empty: the length of the message is what the flag is about.
	for len(data) > 128 {
		addCounter(&counter, 128)
		var block [16]uint64
		for i := 0; i < 16; i++ {
			block[i] = binary.LittleEndian.Uint64(data[i*8 : i*8+8])
		}
		blake2bCompress(&h, &block, counter, false, 12)
		data = data[128:]
	}

	var last [128]byte
	copy(last[:], data)
	addCounter(&counter, uint64(len(data)))
	var block [16]uint64
	for i := 0; i < 16; i++ {
		block[i] = binary.LittleEndian.Uint64(last[i*8 : i*8+8])
	}
	blake2bCompress(&h, &block, counter, true, 12)

	var out [64]byte
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint64(out[i*8:], h[i])
	}
	return out
}

// addCounter adds n to the 128-bit byte counter.
func addCounter(counter *[2]uint64, n uint64) {
	low := counter[0]
	counter[0] += n
	if counter[0] < low {
		counter[1]++
	}
}
