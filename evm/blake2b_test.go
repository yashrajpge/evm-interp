package evm

import (
	"encoding/hex"
	"testing"
)

// The expected digests come from Python's hashlib, which is an implementation
// nobody here wrote: that is what makes this a check of the compression function
// rather than a check that it agrees with itself. The "abc" case is also
// EIP-152's fifth vector, so the two anchors meet.
func TestBlake2bMatchesHashlib(t *testing.T) {
	cases := []struct {
		name  string
		input []byte
		want  string
	}{
		{"empty", nil, "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"},
		{"abc", []byte("abc"), "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"},
		{"the quick brown fox", []byte("The quick brown fox jumps over the lazy dog"), "a8add4bdddfd93e4877d2746e62817b116364a1fa7bc148d95090bc7333b3673f82401cf7aa2e4cb1ecd90296e3f14cb5413f8ed77be73045b13914cdcd6a918"},
		{"a thousand a", bytesOf('a', 1000), "d6a69459fe93fc6b9537ed4336e5099e0dcca3e97290a412500ed7a0daffb03d80cf3650a20e0591f748e10c3c534945ee83d5f2c9722f1a68d98b8c01af23fd"},
	}
	for _, c := range cases {
		sum := blake2bSum(c.input)
		if got := hex.EncodeToString(sum[:]); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

// TestBlake2bBlockBoundary covers the lengths where the padding decision changes:
// a message shorter than a block, exactly one block, and one byte more.
func TestBlake2bBlockBoundary(t *testing.T) {
	for _, n := range []int{127, 128, 129, 255, 256, 257} {
		sum := blake2bSum(bytesOf('x', n))
		if len(sum) != 64 {
			t.Fatalf("length %d gave %d bytes", n, len(sum))
		}
		// Different lengths must not collide, which is the one thing a broken
		// block loop tends to get wrong.
		other := blake2bSum(bytesOf('x', n+1))
		if sum == other {
			t.Fatalf("lengths %d and %d gave the same digest", n, n+1)
		}
	}
}

func bytesOf(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}
