package evm

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"
)

// Two real mainnet transactions, checked against what the network reports for
// them. The bytes are the transaction as broadcast, so a decoder that reads a
// field wrongly fails the round trip before it can produce a wrong sender.

// Transaction 0x7dc5828ebc5a96c68f42cb378e7643fab251dfad094710c16c9cd8fbde330552,
// block 0x1981451, legacy, EIP-155 (v = 37, so chain id 1).
const legacyTransactionHex = "f86a068442dabf20825208940f00535fd464eb18dca1636f4ee24f995c8f0e4a8717d05935b4f2c58025a0f3659e00b4e2473287483ee669b54eb2bad344bf29bd236368ad2a5e98ad50f4a04eb2f973afc7f040868dfe5a1501583c9d85194361df35d9477d241512966b3a"

// Transaction 0x4d9c513dd7eb341fa7fc17ab4482a26de22d94cfd4bf4bcd8fcfacb1e6fcc7f9,
// block 0x196894b, type 2, yParity 0.
const typedTransactionHex = "02f901930182272d8404ffb32b840d0bb0ab8301789d94d189b5649d7e5ad8b0a9c4ea82dfbff22160dbf080b9012474fa41210000000000000000000000000000000000000000000000000000000000000060a9bc3abb9da36fef86dd6d0e561fa71576bfe76b3d179985bf60cd0bf3a72dc920cabd672801cff2e904fe94a467e81a66ce1b8f3428bb24daf9d5017e853baf0000000000000000000000000000000000000000000000000000000000000098dac17f958d2ee523a2206206994597c13d831ec700000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000044a9059cbb00000000000000000000000028d979f778370a4650e7199421a9d9682ff9c988000000000000000000000000000000000000000000000000000000013f5cccac0000000000000000c080a02f4f9bb364fdc69380a5b39b271532aab757c69d7f1862b01b7981685e4cf5bba02f1037df06387850bc5aebb7fbed7df1470a810373a61c674164ba24276bdeae"

func TestLegacyMainnetTransactionRoundTrip(t *testing.T) {
	raw, err := hex.DecodeString(legacyTransactionHex)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := DecodeTransaction(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if tx.Type != 0 {
		t.Fatalf("type = %d, want 0", tx.Type)
	}
	if !bytes.Equal(tx.Encode(), raw) {
		t.Fatal("re-encoding the transaction did not reproduce the bytes")
	}
	if got := hex.EncodeToString(tx.Hash()); got != "7dc5828ebc5a96c68f42cb378e7643fab251dfad094710c16c9cd8fbde330552" {
		t.Fatalf("hash = %s, want the published transaction hash", got)
	}
	if tx.ChainID == nil || tx.ChainID.Int64() != 1 {
		t.Fatalf("chain id = %v, want 1", tx.ChainID)
	}
	if tx.To == nil {
		t.Fatal("the transaction has a recipient")
	}
	sender, err := tx.Sender()
	if err != nil {
		t.Fatalf("sender: %v", err)
	}
	if sender.Hex() != "0xe80c50632eeab677519a073ad95c69893f0852d4" {
		t.Fatalf("sender = %s, want the address the network reports", sender.Hex())
	}
}

func TestTypedMainnetTransactionRoundTrip(t *testing.T) {
	raw, err := hex.DecodeString(typedTransactionHex)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := DecodeTransaction(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if tx.Type != 2 {
		t.Fatalf("type = %d, want 2", tx.Type)
	}
	if !bytes.Equal(tx.Encode(), raw) {
		t.Fatal("re-encoding the transaction did not reproduce the bytes")
	}
	if got := hex.EncodeToString(tx.Hash()); got != "4d9c513dd7eb341fa7fc17ab4482a26de22d94cfd4bf4bcd8fcfacb1e6fcc7f9" {
		t.Fatalf("hash = %s, want the published transaction hash", got)
	}
	if tx.MaxFeePerGas == nil || tx.MaxPriorityFeePerGas == nil {
		t.Fatal("a type 2 transaction carries both fee fields")
	}
	sender, err := tx.Sender()
	if err != nil {
		t.Fatalf("sender: %v", err)
	}
	if sender.Hex() != "0xff3227f2da4503a4dc2f0d105fddef2c317ba086" {
		t.Fatalf("sender = %s, want the address the network reports", sender.Hex())
	}
	// The signing hash is the one the ecrecover tests already use, which ties
	// the transaction decoder to the precompile it feeds.
	wantSigningHash := "6cee1f9750dc521b4ab3d6dc60a84e04e60a0823f659db5db65b546f3de08531"
	if got := hex.EncodeToString(tx.SigningHash()); got != wantSigningHash {
		t.Fatalf("signing hash = %s, want %s", got, wantSigningHash)
	}
}

func TestDecodeRejectsMalformedTransactions(t *testing.T) {
	cases := []struct{ name, hex string }{
		{"empty", ""},
		{"unknown type", "05c0"},
		{"legacy list with eight fields", "c88080808080808080"},
		{"trailing bytes", "c0c0"},
		{"typed body that is not a list", "02" + "80"},
	}
	for _, c := range cases {
		raw, err := hex.DecodeString(c.hex)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if _, err := DecodeTransaction(raw); err == nil {
			t.Errorf("%s: decoded without an error", c.name)
		}
	}
}

// TestTypedAccessListTransactionRoundTrip covers EIP-2930, which no recent
// mainnet block still contains. The transaction is built here rather than taken
// from the chain, so this checks the encoding and the access list decoding, not
// a signature: the two mainnet tests above are what anchor recovery.
func TestTypedAccessListTransactionRoundTrip(t *testing.T) {
	to := Address{0x99}
	var slot [32]byte
	slot[31] = 3
	tx := &Transaction{
		Type:     1,
		ChainID:  big.NewInt(1),
		Nonce:    7,
		GasPrice: big.NewInt(20_000_000_000),
		Gas:      21000,
		To:       &to,
		Value:    big.NewInt(1_000_000),
		Data:     nil,
		AccessList: []AccessTuple{{
			Address:     Address{0x77},
			StorageKeys: [][32]byte{slot},
		}},
		YParity: 1,
		R:       big.NewInt(0x1234),
		S:       big.NewInt(0x5678),
	}
	raw := tx.Encode()
	if raw[0] != 0x01 {
		t.Fatalf("type byte is %#x, want 0x01", raw[0])
	}
	decoded, err := DecodeTransaction(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(decoded.AccessList) != 1 || decoded.AccessList[0].Address != (Address{0x77}) {
		t.Fatalf("access list decoded as %+v", decoded.AccessList)
	}
	if len(decoded.AccessList[0].StorageKeys) != 1 || decoded.AccessList[0].StorageKeys[0] != slot {
		t.Fatalf("storage keys decoded as %v", decoded.AccessList[0].StorageKeys)
	}
	if !bytes.Equal(decoded.Encode(), raw) {
		t.Fatal("re-encoding the transaction did not reproduce the bytes")
	}
	if decoded.GasPrice.Cmp(tx.GasPrice) != 0 {
		t.Fatalf("gas price = %s, want %s", decoded.GasPrice, tx.GasPrice)
	}
}
