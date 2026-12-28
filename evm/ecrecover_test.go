package evm

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"
)

// signForTest produces a signature for the recovery tests. It is signing code
// that exists only so there is something to recover; the interpreter never signs
// anything.
func signForTest(d *big.Int, hash []byte, k *big.Int) (*big.Int, *big.Int, int) {
	z := new(big.Int).SetBytes(hash)
	bigR := scalarMult(k, generator())
	r := new(big.Int).Mod(bigR.x, curveN)
	kInverse := new(big.Int).ModInverse(k, curveN)
	rd := new(big.Int).Mul(r, d)
	s := new(big.Int).Mod(new(big.Int).Mul(kInverse, new(big.Int).Add(z, rd)), curveN)
	return r, s, int(bigR.y.Bit(0))
}

// addressOf returns the address for a private key, so a test can check what
// recovery produced against something it did not compute the same way.
func addressOf(d *big.Int) Address {
	public := scalarMult(d, generator())
	return addressOfPoint(public)
}

// addressOfPoint hashes x || y without the 0x04 prefix, which is what Ethereum
// defines an address to be.
func addressOfPoint(public point) Address {
	encoded := append(public.x.FillBytes(make([]byte, 32)), public.y.FillBytes(make([]byte, 32))...)
	hash := Keccak256(encoded)
	var address Address
	copy(address[:], hash[12:])
	return address
}

func TestRecoverAddressFromItsOwnSignature(t *testing.T) {
	// Signing and recovery share the point arithmetic but not the formula: the
	// test is only worth something because the two paths differ.
	d, _ := new(big.Int).SetString("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef", 16)
	k, _ := new(big.Int).SetString("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef", 16)
	hash := Keccak256([]byte("a message to sign"))
	r, s, recoveryID := signForTest(d, hash, k)

	got := recoverAddress(hash, recoveryID, r, s)
	if got == nil {
		t.Fatal("recovery returned nothing for a signature it should accept")
	}
	want := addressOf(d)
	if *got != want {
		t.Fatalf("recovered %s, want %s", got.Hex(), want.Hex())
	}

	// The wrong recovery id picks the other point and must give a different
	// address rather than the same one.
	other := recoverAddress(hash, 1-recoveryID, r, s)
	if other != nil && *other == want {
		t.Fatal("both recovery ids produced the signing address")
	}
}

func TestRecoveryRejectsBadSignatures(t *testing.T) {
	d, _ := new(big.Int).SetString("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef", 16)
	k, _ := new(big.Int).SetString("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef", 16)
	hash := Keccak256([]byte("a message to sign"))
	r, s, recoveryID := signForTest(d, hash, k)

	zero := big.NewInt(0)
	tooBig := new(big.Int).Add(curveN, big.NewInt(1))
	cases := []struct {
		name       string
		recoveryID int
		r, s       *big.Int
	}{
		{"zero r", recoveryID, zero, s},
		{"zero s", recoveryID, r, zero},
		{"r at the curve order", recoveryID, tooBig, s},
		{"s at the curve order", recoveryID, r, tooBig},
		{"recovery id out of range", 2, r, s},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if address := recoverAddress(hash, tc.recoveryID, tc.r, tc.s); address != nil {
				t.Fatalf("accepted a bad signature and returned %s", address.Hex())
			}
		})
	}
}

func TestEcrecoverPrecompile(t *testing.T) {
	d, _ := new(big.Int).SetString("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef", 16)
	k, _ := new(big.Int).SetString("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef", 16)
	hash := Keccak256([]byte("precompile input"))
	r, s, recoveryID := signForTest(d, hash, k)

	input := make([]byte, 128)
	copy(input[0:32], hash)
	new(big.Int).SetInt64(int64(27 + recoveryID)).FillBytes(input[32:64])
	r.FillBytes(input[64:96])
	s.FillBytes(input[96:128])

	out, err := runPrecompile(1, input, 10000)
	if err != nil {
		t.Fatalf("ecrecover: %v", err)
	}
	want := addressOf(d)
	if len(out) != 32 || !bytes.Equal(out[12:], want[:]) {
		t.Fatalf("ecrecover returned %x, want %s left-padded", out, want.Hex())
	}

	// A signature that does not recover returns empty output, not an error.
	garbage := make([]byte, 128)
	copy(garbage[0:32], hash)
	garbage[63] = 27
	out, err = runPrecompile(1, garbage, 10000)
	if err != nil {
		t.Fatalf("ecrecover of a zero signature errored: %v", err)
	}
	if len(out) != 0 {
		t.Fatalf("a zero signature returned %x", out)
	}

	// v = 0 and v = 1 are the other accepted encoding.
	input[63] = byte(recoveryID)
	out, err = runPrecompile(1, input, 10000)
	if err != nil || len(out) != 32 {
		t.Fatalf("ecrecover with v = 0/1: %x (%v)", out, err)
	}
}

func TestEcrecoverThroughACall(t *testing.T) {
	// The same signature, but reached the way a contract reaches it.
	d, _ := new(big.Int).SetString("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef", 16)
	k, _ := new(big.Int).SetString("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef", 16)
	hash := Keccak256([]byte("called from bytecode"))
	r, s, recoveryID := signForTest(d, hash, k)

	input := make([]byte, 128)
	copy(input[0:32], hash)
	new(big.Int).SetInt64(int64(27 + recoveryID)).FillBytes(input[32:64])
	r.FillBytes(input[64:96])
	s.FillBytes(input[96:128])

	// Write the 128-byte input to memory, then CALL 0x01 with it.
	p := newProg()
	for i := 0; i < 4; i++ {
		p.op(0x7f) // PUSH32
		p.op(input[i*32 : (i+1)*32]...)
		p.push1(byte(i * 32))
		p.op(0x52) // MSTORE
	}
	p.push1(0x20) // retSize
	p.push1(0x80) // retOffset, past the input
	p.push1(0x80) // argsSize
	p.push1(0x00) // argsOffset
	p.push1(0x00) // value
	p.pushAddress(precompileAddress(1))
	p.push2(0xffff)
	p.op(0xf1) // CALL
	p.op(0x50) // POP the flag
	p.op(0x60, 0x20, 0x60, 0x80, 0xf3)

	res := Execute(Config{Code: p.assemble(t), Gas: 300000})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	want := addressOf(d)
	if len(res.Return) != 32 || !bytes.Equal(res.Return[12:], want[:]) {
		t.Fatalf("the call returned %x, want %s", res.Return, want.Hex())
	}
}

func TestRecoveredAddressIsHex(t *testing.T) {
	// A small guard on the presentation helper the messages use.
	var address Address
	address[19] = 0x01
	if hex.EncodeToString(address[:]) != "0000000000000000000000000000000000000001" {
		t.Fatal("address bytes are not big-endian")
	}
	if address.Hex() != "0x0000000000000000000000000000000000000001" {
		t.Fatalf("Hex() = %s", address.Hex())
	}
}

// The addresses for private keys 1 and 2 are published values, so they check the
// curve arithmetic and the address derivation against something outside this
// repository rather than against itself.
func TestAddressOfPublishedPrivateKeys(t *testing.T) {
	cases := []struct{ key, address string }{
		{"1", "7e5f4552091a69125d5dfcb7b8c2659029395bdf"},
		{"2", "2b5ad5c4795c026514f8317c7a215e218dccd6cf"},
	}
	for _, c := range cases {
		d, _ := new(big.Int).SetString(c.key, 16)
		if got := addressOf(d).Hex(); got != "0x"+c.address {
			t.Errorf("private key %s -> %s, want 0x%s", c.key, got, c.address)
		}
	}
}

// TestRecoverMainnetTransactionSender recovers the sender of a real mainnet
// transaction and compares it with the sender the network reports.
//
// Transaction 0x4d9c513dd7eb341fa7fc17ab4482a26de22d94cfd4bf4bcd8fcfacb1e6fcc7f9
// (block 0x196894b, type 2, yParity 0). The signing hash is keccak256 over
// 0x02 || rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to,
// value, data, accessList]) for that transaction, and "from" is
// 0xff3227f2da4503a4dc2f0d105fddef2c317ba086. Nothing in the transaction was
// produced by this repository, so the test fails if recovery is wrong in any way
// the self-consistency tests cannot see.
func TestRecoverMainnetTransactionSender(t *testing.T) {
	hash, err := hex.DecodeString("6cee1f9750dc521b4ab3d6dc60a84e04e60a0823f659db5db65b546f3de08531")
	if err != nil {
		t.Fatal(err)
	}
	r, _ := new(big.Int).SetString("2f4f9bb364fdc69380a5b39b271532aab757c69d7f1862b01b7981685e4cf5bb", 16)
	s, _ := new(big.Int).SetString("2f1037df06387850bc5aebb7fbed7df1470a810373a61c674164ba24276bdeae", 16)
	got := recoverAddress(hash, 0, r, s)
	if got == nil {
		t.Fatal("recovery returned nothing for a real signature")
	}
	if got.Hex() != "0xff3227f2da4503a4dc2f0d105fddef2c317ba086" {
		t.Fatalf("recovered %s, want the sender 0xff3227f2da4503a4dc2f0d105fddef2c317ba086", got.Hex())
	}
}
