package evm

import (
	"encoding/hex"
	"math/big"
	"testing"
)

// The encoding examples are the ones in the RLP specification itself.
func TestRLPEncodesTheSpecificationExamples(t *testing.T) {
	cases := []struct {
		name string
		item rlpItem
		hex  string
	}{
		{"empty string", RLPString(nil), "80"},
		{"dog", RLPString([]byte("dog")), "83646f67"},
		{"single byte", RLPString([]byte{0x0f}), "0f"},
		{"zero", RLPUint64(0), "80"},
		{"fifteen", RLPUint64(15), "0f"},
		{"one thousand and twenty four", RLPUint64(1024), "820400"},
		{"empty list", RLPList(), "c0"},
		{"list of two strings", RLPList(RLPString([]byte("cat")), RLPString([]byte("dog"))), "c88363617483646f67"},
		{"list of a list", RLPList(RLPList(), RLPList(RLPList()), RLPList(RLPList(), RLPList(RLPList()))), "c7c0c1c0c3c0c1c0"},
	}
	for _, c := range cases {
		if got := hex.EncodeToString(c.item.Encode()); got != c.hex {
			t.Errorf("%s: encoded %s, want %s", c.name, got, c.hex)
		}
	}
}

func TestRLPLongStringUsesAWidthPrefix(t *testing.T) {
	// A 56-byte string is the first that needs a length-of-length byte.
	value := make([]byte, 56)
	encoded := hex.EncodeToString(RLPString(value).Encode())
	if encoded[:4] != "b838" {
		t.Fatalf("56-byte string encoded as %s..., want a b838 prefix", encoded[:4])
	}
}

func TestRLPRoundTrip(t *testing.T) {
	item := RLPList(
		RLPString([]byte("a value")),
		RLPUint64(1234567890),
		RLPList(RLPString(nil), RLPUint64(0)),
	)
	decoded, err := RLPDecode(item.Encode())
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got := hex.EncodeToString(decoded.Encode()); got != hex.EncodeToString(item.Encode()) {
		t.Fatalf("round trip changed the encoding: %s", got)
	}
}

func TestRLPRejectsNonCanonicalEncodings(t *testing.T) {
	cases := []struct{ name, hex string }{
		{"single byte with a length prefix", "8100"},
		{"long string for a short payload", "b80100"},
		{"length with a leading zero byte", "b9003800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"},
		{"truncated string", "83646f"},
		{"truncated list", "c8836361"},
		{"trailing bytes", "c0c0"},
		{"empty input", ""},
	}
	for _, c := range cases {
		raw, err := hex.DecodeString(c.hex)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if _, err := RLPDecode(raw); err == nil {
			t.Errorf("%s: decoded without an error", c.name)
		}
	}
}

func TestRLPIntegerHasNoLeadingZero(t *testing.T) {
	// 0x0004 is not how RLP writes 4, so reading it as an integer is an error
	// even though the bytes decode as a string.
	item, err := RLPDecode([]byte{0x82, 0x00, 0x04})
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if _, err := item.Uint(); err == nil {
		t.Fatal("an integer with a leading zero byte was accepted")
	}
}

func TestCreateAddressUsesTheGeneralEncoder(t *testing.T) {
	// The CREATE address derivation must not have changed when the encoder did.
	sender := Address{0x6a}
	first := CreateAddress(sender, 0)
	second := CreateAddress(sender, 1)
	if first == second {
		t.Fatal("different nonces gave the same address")
	}
	// The same address mainnet gives for the first contract of a known account
	// is checked in interp_test.go; this only pins that the path still runs.
	var zero Address
	if CreateAddress(zero, 0) == zero {
		t.Fatal("CreateAddress returned the zero address")
	}
}

func TestRLPUintOfALargeValue(t *testing.T) {
	value, _ := new(big.Int).SetString("deadbeefcafebabe", 16)
	encoded := RLPUint(value).Encode()
	decoded, err := RLPDecode(encoded)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	got, err := decoded.Uint()
	if err != nil {
		t.Fatalf("uint: %v", err)
	}
	if got.Cmp(value) != 0 {
		t.Fatalf("round trip gave %s, want %s", got, value)
	}
}
