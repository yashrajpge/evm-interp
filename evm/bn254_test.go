package evm

import (
	"encoding/hex"
	"math/big"
	"testing"
)

// The expected values below come from a separate implementation of the same
// curve in Python, written from EIP-196's parameters rather than from this code,
// so agreeing with them is evidence about the arithmetic rather than about its
// self-consistency. The two properties that pin the parameters are here as well:
// the generator is on the curve, and the group order really is the order.
const (
	bn254TwoG   = "030644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd315ed738c0e0a7c92e7845f96b2ae9c0a68a6a449e3538fc7ff3ebf7a5a18a2c4"
	bn254ThreeG = "0769bf9ac56bea3ff40232bcb1b6bd159315d84715b8e679f2d355961915abf02ab799bee0489429554fdb7c8d086475319e63b40b9c5b57cdf1ff3dd9fe2261"
	bn25412345G = "1936f7b07be20ac4b7faac53aba252c44112b369f437c12d75b8157882b390aa055c38c27b1dc7fbbdfbb7b4795e92d0d838126c25b6771908f9a23c35c8921a"
	bn254BigG   = "2fe54c5b11d6a8fa8e6be7d0e452c4be0b9dc620d23e94bfb2e76fab3ba73ffe051d7b4c2a6d3c7552159b43695ddd2970a9667ce18e61ec1e7da23fda80a5c3"
	bn254MinusG = "000000000000000000000000000000000000000000000000000000000000000130644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45"
)

func TestBn254GeneratorIsOnTheCurve(t *testing.T) {
	if !bn254OnCurve(bn254Generator()) {
		t.Fatal("the generator is not on y^2 = x^3 + 3")
	}
	// A point that is not on the curve must be rejected.
	bad := bn254Point{x: big.NewInt(1), y: big.NewInt(3)}
	if bn254OnCurve(bad) {
		t.Fatal("(1, 3) was accepted as a curve point")
	}
}

func TestBn254GroupOrder(t *testing.T) {
	// n * G is the point at infinity, which is what makes n the order. This is
	// the check that fails if the modulus or the order is wrong.
	if got := bn254ScalarMul(bn254Order, bn254Generator()); !got.inf {
		t.Fatalf("n*G = %x, want infinity", got.encode())
	}
	// (n-1)G must be -G, which for this curve is (1, p-2).
	minusOne := new(big.Int).Sub(bn254Order, big.NewInt(1))
	got := bn254ScalarMul(minusOne, bn254Generator())
	if hex.EncodeToString(got.encode()) != bn254MinusG {
		t.Fatalf("(n-1)G = %x, want %s", got.encode(), bn254MinusG)
	}
}

func TestBn254MatchesTheIndependentImplementation(t *testing.T) {
	// The scalars are decimal, the way the Python that produced them was written.
	cases := []struct {
		scalar string
		want   string
	}{
		{"2", bn254TwoG},
		{"3", bn254ThreeG},
		{"12345", bn25412345G},
		{"295990755076957304699390954000840642031", bn254BigG}, // 0xdeadbeefcafebabe1234567890abcdef
	}
	for _, c := range cases {
		k, _ := new(big.Int).SetString(c.scalar, 10)
		got := bn254ScalarMul(k, bn254Generator())
		if hex.EncodeToString(got.encode()) != c.want {
			t.Errorf("%s*G = %x, want %s", c.scalar, got.encode(), c.want)
		}
	}
}

func TestBn254GroupLaws(t *testing.T) {
	two, _ := new(big.Int).SetString("2", 16)
	three, _ := new(big.Int).SetString("3", 16)
	five := big.NewInt(5)
	g := bn254Generator()
	twoG := bn254ScalarMul(two, g)
	threeG := bn254ScalarMul(three, g)

	// G + G is 2G, and 2G + G is 3G.
	if got := bn254Add(g, g); got.encode() == nil || hex.EncodeToString(got.encode()) != bn254TwoG {
		t.Fatalf("G+G = %x, want 2G", got.encode())
	}
	if got := bn254Add(twoG, g); hex.EncodeToString(got.encode()) != bn254ThreeG {
		t.Fatalf("2G+G = %x, want 3G", got.encode())
	}
	// Addition commutes.
	if hex.EncodeToString(bn254Add(twoG, g).encode()) != hex.EncodeToString(bn254Add(g, twoG).encode()) {
		t.Fatal("addition did not commute")
	}
	// 2G + 3G is 5G, which is also 5*G.
	if a, b := bn254Add(twoG, threeG), bn254ScalarMul(five, g); hex.EncodeToString(a.encode()) != hex.EncodeToString(b.encode()) {
		t.Fatalf("2G+3G = %x, want 5G = %x", a.encode(), b.encode())
	}
	// A point plus its negation is infinity.
	neg := bn254Point{x: new(big.Int).Set(g.x), y: bn254Mod(new(big.Int).Neg(g.y))}
	if got := bn254Add(g, neg); !got.inf {
		t.Fatalf("G + (-G) = %x, want infinity", got.encode())
	}
	// Adding infinity changes nothing.
	if got := bn254Add(g, bn254Infinity()); hex.EncodeToString(got.encode()) != hex.EncodeToString(g.encode()) {
		t.Fatal("G + O changed G")
	}
}
