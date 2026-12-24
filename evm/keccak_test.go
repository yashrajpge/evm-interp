package evm

import (
	"encoding/hex"
	"strings"
	"testing"
)

// The three vectors every Keccak-256 implementation is checked against. They
// are published values, not this code's output.
func TestKeccak256KnownVectors(t *testing.T) {
	cases := []struct{ input, want string }{
		{"", "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"},
		{"abc", "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"},
		{"The quick brown fox jumps over the lazy dog", "4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15"},
		{"transfer(address,uint256)", "a9059cbb2ab09eb219583f4a59a5d0623ade346d962bcd4e46b11da047c9049b"},
	}
	for _, tc := range cases {
		got := hex.EncodeToString(Keccak256([]byte(tc.input)))
		if got != tc.want {
			t.Fatalf("keccak256(%q) = %s, want %s", tc.input, got, tc.want)
		}
	}
}

func TestKeccak256AcrossBlockBoundaries(t *testing.T) {
	// The rate is 136 bytes: lengths just below, at and above it exercise the
	// absorb loop and the padding together.
	for _, n := range []int{0, 1, 135, 136, 137, 271, 272, 273, 1000} {
		input := []byte(strings.Repeat("a", n))
		first := hex.EncodeToString(Keccak256(input))
		second := hex.EncodeToString(Keccak256(input))
		if first != second {
			t.Fatalf("hashing %d bytes twice gave different answers", n)
		}
		if len(first) != 64 {
			t.Fatalf("hash of %d bytes is not 32 bytes", n)
		}
	}
	// A block boundary must change the answer: 135 and 136 bytes cannot collide.
	if hex.EncodeToString(Keccak256([]byte(strings.Repeat("a", 135)))) ==
		hex.EncodeToString(Keccak256([]byte(strings.Repeat("a", 136)))) {
		t.Fatal("hashes of 135 and 136 bytes collide")
	}
}

func TestKeccak256IsNotSHA3(t *testing.T) {
	// SHA3-256 of the empty string is a3f2..., Keccak-256 is c5d2.... If this
	// test ever fails with the SHA3 value, the padding byte changed to 0x06.
	got := hex.EncodeToString(Keccak256(nil))
	if got == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a" {
		t.Fatal("this is SHA3-256, not Keccak-256: the padding byte is wrong")
	}
}
