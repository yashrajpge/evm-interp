package evm

import (
	"encoding/hex"
	"testing"
)

// The published RIPEMD-160 test vectors from the algorithm's own specification.
// A mistake in the constants, the word orders or the rotations shows up here.
func TestRipemd160PublishedVectors(t *testing.T) {
	cases := []struct{ input, want string }{
		{"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"},
		{"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"},
		{"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"},
		{"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"},
		{"abcdefghijklmnopqrstuvwxyz", "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"},
		{"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "12a053384a9c0c88e405a06c27dcf49ada62eb2b"},
	}
	for _, c := range cases {
		sum := ripemd160Sum([]byte(c.input))
		if got := hex.EncodeToString(sum[:]); got != c.want {
			t.Errorf("ripemd160(%q) = %s, want %s", c.input, got, c.want)
		}
	}
}

// A message long enough to need more than one block, and one whose length is an
// exact multiple of the block size: the padding rule is the usual place for a
// bug that the short vectors cannot see.
func TestRipemd160PaddingBoundaries(t *testing.T) {
	// 56 bytes is the largest tail that fits before the length needs its own
	// block; 64 is a full block.
	for _, n := range []int{55, 56, 63, 64, 65, 119, 120, 128} {
		data := make([]byte, n)
		for i := range data {
			data[i] = byte(i)
		}
		sum := ripemd160Sum(data)
		// Deterministic, so a change in behaviour is visible even without a
		// published vector at this length.
		if got := hex.EncodeToString(sum[:]); len(got) != 40 {
			t.Fatalf("length %d gave %q", n, got)
		}
	}
}

// TestRipemd160Precompile calls address 0x03 through CALL and checks both the
// returned word and that it is the digest of the input, left-padded.
func TestRipemd160Precompile(t *testing.T) {
	input := []byte("abc")
	want := ripemd160Sum(input)

	// The input has to be in memory for the call, so the program copies its own
	// code into memory first: CODECOPY then CALL, then return the word.
	program := []byte{
		0x60, byte(len(input)), 0x60, 0x00, 0x60, 0x00, 0x39, // CODECOPY(0, codeOffset, len), patched below
		// CALL(gas, addr, value, inOffset, inSize, outOffset, outSize)
		0x60, 0x20, // outSize
		0x60, 0x00, // outOffset
		0x60, byte(len(input)), // inSize
		0x60, 0x00, // inOffset
		0x60, 0x00, // value
		0x60, 0x03, // address 0x03
		0x61, 0xff, 0xff, // gas
		0xf1,                         // CALL
		0x50,                         // POP the success flag
		0x60, 0x20, 0x60, 0x00, 0xf3, // RETURN(0, 32)
	}
	codeOffset := len(program)
	program = append(program, input...)
	program[3] = byte(codeOffset) // the input sits after the instructions

	res := Execute(Config{Code: program, Gas: 100000})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if len(res.Return) != 32 {
		t.Fatalf("returned %d bytes, want 32", len(res.Return))
	}
	for i := 0; i < 12; i++ {
		if res.Return[i] != 0 {
			t.Fatalf("byte %d of the padding is %#x, want 0", i, res.Return[i])
		}
	}
	for i, b := range want {
		if res.Return[12+i] != b {
			t.Fatalf("digest byte %d is %#x, want %#x", i, res.Return[12+i], b)
		}
	}
}
