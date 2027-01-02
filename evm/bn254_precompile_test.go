package evm

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
)

// encodePointHex is a small helper: the 64-byte encoding of k*G.
func encodePointHex(t *testing.T, k string) []byte {
	t.Helper()
	scalar, ok := new(big.Int).SetString(k, 16)
	if !ok {
		t.Fatalf("bad scalar %q", k)
	}
	return bn254ScalarMul(scalar, bn254Generator()).encode()
}

func TestEcaddPrecompile(t *testing.T) {
	// G + G must come back as 2G, in the 64-byte output format.
	input := append(encodePointHex(t, "1"), encodePointHex(t, "1")...)
	out, err := bn254Ecadd(input)
	if err != nil {
		t.Fatalf("ecadd: %v", err)
	}
	want, _ := hex.DecodeString(bn254TwoG)
	if !bytes.Equal(out, want) {
		t.Fatalf("G+G = %x, want %s", out, bn254TwoG)
	}

	// Infinity is encoded as (0, 0) and behaves as the identity.
	infinity := make([]byte, 64)
	withInfinity := append(append([]byte{}, encodePointHex(t, "1")...), infinity...)
	out, err = bn254Ecadd(withInfinity)
	if err != nil {
		t.Fatalf("G+O: %v", err)
	}
	if !bytes.Equal(out, encodePointHex(t, "1")) {
		t.Fatalf("G+O = %x, want G", out)
	}

	// A point off the curve is an error, not something to add.
	offCurve := make([]byte, 128)
	offCurve[31] = 1 // x = 1
	offCurve[63] = 3 // y = 3
	if _, err := bn254Ecadd(offCurve); !errors.Is(err, ErrPrecompileInput) {
		t.Fatalf("an off-curve point returned %v, want ErrPrecompileInput", err)
	}

	// The input has to be exactly 128 bytes.
	if _, err := bn254Ecadd(make([]byte, 127)); !errors.Is(err, ErrPrecompileInput) {
		t.Fatalf("a short input returned %v", err)
	}
}

func TestEcmulPrecompile(t *testing.T) {
	// 3*G through the precompile.
	input := append(encodePointHex(t, "1"), make([]byte, 32)...)
	input[95] = 3
	out, err := bn254Ecmul(input)
	if err != nil {
		t.Fatalf("ecmul: %v", err)
	}
	want, _ := hex.DecodeString(bn254ThreeG)
	if !bytes.Equal(out, want) {
		t.Fatalf("3*G = %x, want %s", out, bn254ThreeG)
	}

	// A scalar of zero gives infinity, encoded as zeroes.
	zero := append(encodePointHex(t, "1"), make([]byte, 32)...)
	out, err = bn254Ecmul(zero)
	if err != nil {
		t.Fatalf("0*G: %v", err)
	}
	if !bytes.Equal(out, make([]byte, 64)) {
		t.Fatalf("0*G = %x, want the zero encoding of infinity", out)
	}

	// The scalar is reduced modulo the group order, so n+1 behaves as 1.
	orderPlusOne := new(big.Int).Add(bn254Order, big.NewInt(1))
	input = append(encodePointHex(t, "1"), orderPlusOne.FillBytes(make([]byte, 32))...)
	out, err = bn254Ecmul(input)
	if err != nil {
		t.Fatalf("(n+1)*G: %v", err)
	}
	if !bytes.Equal(out, encodePointHex(t, "1")) {
		t.Fatalf("(n+1)*G = %x, want G", out)
	}
}
