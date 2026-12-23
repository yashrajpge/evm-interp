package evm

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
)

// returnTop stores the top of the stack at memory 0 and returns that word, so a
// test can read the result of an expression without leaving the interpreter.
const returnTop = "60005260206000f3"

// returnMem returns the 32 bytes at memory 0, for when the result is already in
// memory and the stack is empty.
const returnMem = "60206000f3"

func code(t *testing.T, hexCode string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(hexCode)
	if err != nil {
		t.Fatalf("bad test code %q: %v", hexCode, err)
	}
	return raw
}

func run(t *testing.T, hexCode string, gas uint64) Result {
	t.Helper()
	res := Execute(Config{Code: code(t, hexCode), Gas: gas})
	if res.Err != nil {
		t.Fatalf("unexpected error: %v (after %d steps)", res.Err, res.Steps)
	}
	return res
}

// value reads the returned word as an unsigned integer.
func value(t *testing.T, res Result) *big.Int {
	t.Helper()
	return new(big.Int).SetBytes(res.Return)
}

func TestArithmetic(t *testing.T) {
	cases := []struct {
		name string
		code string
		want *big.Int
	}{
		{"add", "6002600301", big.NewInt(5)},
		{"sub takes top minus second", "6002600303", big.NewInt(1)},
		{"mul", "6002600302", big.NewInt(6)},
		{"div takes top over second", "6002600304", big.NewInt(1)},
		{"div by zero is zero", "6002600004", big.NewInt(0)},
		{"mod", "6007600306", big.NewInt(3)},
		{"exp is base to the exponent", "600360020a", big.NewInt(8)},
		{"and", "600f600f16", big.NewInt(15)},
		{"or", "600f603017", big.NewInt(63)},
		{"xor", "600f600f18", big.NewInt(0)},
		{"not of zero", "600019", new(big.Int).Sub(Word, big.NewInt(1))},
		{"iszero", "600015", big.NewInt(1)},
		{"lt true", "6003600210", big.NewInt(1)},
		{"lt false", "6002600310", big.NewInt(0)},
		{"gt true", "6002600311", big.NewInt(1)},
		{"eq", "6007600714", big.NewInt(1)},
		{"shl", "600860011b", big.NewInt(16)},
		{"shr", "600160081c", big.NewInt(0)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := value(t, run(t, tc.code+returnTop, 100000))
			if got.Cmp(tc.want) != 0 {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

func TestSignedComparisons(t *testing.T) {
	// SLT of -1 and 0 is true: -1 < 0 in two's complement.
	minusOne := "7f" + "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	res := run(t, "6000"+minusOne+"12"+returnTop, 100000) // PUSH1 0, PUSH32 -1, SLT
	if value(t, res).Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("SLT(-1, 0) should be 1, got %v", value(t, res))
	}
	// SAR of -1 by 1 is still -1.
	res = run(t, minusOne+"60011d"+returnTop, 100000)
	if value(t, res).Cmp(new(big.Int).Sub(Word, big.NewInt(1))) != 0 {
		t.Fatalf("SAR(-1, 1) should stay -1, got %v", value(t, res))
	}
}

func TestMemoryAndReturn(t *testing.T) {
	res := run(t, "6042600052"+returnMem, 100000)
	if len(res.Return) != 32 || res.Return[31] != 0x42 {
		t.Fatalf("expected 0x42 in the last byte, got %x", res.Return)
	}
	// MSIZE grows in 32-byte words: one MSTORE makes it 32.
	res = run(t, "6042600052"+"59"+returnTop, 100000)
	if value(t, res).Cmp(big.NewInt(32)) != 0 {
		t.Fatalf("MSIZE after one MSTORE should be 32, got %v", value(t, res))
	}
	// MSTORE8 writes a single byte.
	res = run(t, "60ff601f53"+returnMem, 100000)
	if res.Return[31] != 0xff {
		t.Fatalf("MSTORE8 did not write the last byte: %x", res.Return)
	}
}

func TestStorageRoundTrip(t *testing.T) {
	// SSTORE slot 1 = 0x2a, then SLOAD slot 1 and return it.
	res := run(t, "602a600155"+"600154"+returnTop, 100000)
	if value(t, res).Cmp(big.NewInt(0x2a)) != 0 {
		t.Fatalf("SLOAD did not return the stored value: %x", res.Return)
	}
	var key [32]byte
	key[31] = 1
	stored, ok := res.Storage[key]
	if !ok || stored.Cmp(big.NewInt(0x2a)) != 0 {
		t.Fatal("post-state does not hold the write")
	}
}

// prog is a tiny assembler so the loop test can talk about labels instead of
// hand-counted program counters.
type prog struct {
	bytes  []byte
	labels map[string]int
	patches map[string][]int
}

func newProg() *prog {
	return &prog{labels: map[string]int{}, patches: map[string][]int{}}
}

func (p *prog) op(b ...byte) { p.bytes = append(p.bytes, b...) }

func (p *prog) push1(v byte) { p.op(0x60, v) }

func (p *prog) label(name string) {
	p.labels[name] = len(p.bytes)
	p.op(0x5b)
}

// jumpTo emits PUSH1 <target> and remembers where to patch the target.
func (p *prog) jumpTo(name string) {
	p.op(0x60, 0x00)
	p.patches[name] = append(p.patches[name], len(p.bytes)-1)
}

func (p *prog) assemble(t *testing.T) []byte {
	t.Helper()
	for name, at := range p.patches {
		target, ok := p.labels[name]
		if !ok {
			t.Fatalf("no label %q", name)
		}
		for _, index := range at {
			p.bytes[index] = byte(target)
		}
	}
	return p.bytes
}

func TestLoopSumsOneToTen(t *testing.T) {
	// sum lives in slot 0, the counter on the stack.
	p := newProg()
	p.push1(0)
	p.push1(0)
	p.op(0x55) // SSTORE 0 <- 0
	p.push1(1) // i = 1
	p.label("loop")
	p.op(0x80)     // DUP1        [i, i]
	p.push1(10)    //             [i, i, 10]
	p.op(0x10)     // LT          [i, 10 < i]  (exit when i > 10)
	p.jumpTo("end")
	p.op(0x57)     // JUMPI
	p.op(0x80)     // DUP1        [i, i]
	p.push1(0)
	p.op(0x54)     // SLOAD       [i, i, sum]
	p.op(0x01)     // ADD         [i, i+sum]
	p.push1(0)
	p.op(0x55)     // SSTORE 0 <- i+sum
	p.push1(1)
	p.op(0x01)     // ADD         [i+1]
	p.jumpTo("loop")
	p.op(0x56)     // JUMP
	p.label("end")
	p.push1(0)
	p.op(0x54) // SLOAD sum
	p.op(0x90) // SWAP1 (bring the sum above the counter)
	p.op(0x50) // POP   (drop the counter)
	p.op(0x60, 0x00, 0x52) // MSTORE 0 <- sum
	p.op(0x60, 0x20, 0x60, 0x00, 0xf3)

	res := Execute(Config{Code: p.assemble(t), Gas: 1000000})
	if res.Err != nil {
		t.Fatalf("error: %v (after %d steps)", res.Err, res.Steps)
	}
	if value(t, res).Cmp(big.NewInt(55)) != 0 {
		t.Fatalf("sum 1..10 should be 55, got %v", value(t, res))
	}
}

func TestRevertCarriesDataAndGas(t *testing.T) {
	res := Execute(Config{Code: code(t, "61dead600052"+"60206000fd"), Gas: 100000})
	if !res.Reverted {
		t.Fatal("expected a revert")
	}
	if !errors.Is(res.Err, ErrReverted) {
		t.Fatalf("expected ErrReverted, got %v", res.Err)
	}
	if len(res.Return) != 32 || res.Return[30] != 0xde || res.Return[31] != 0xad {
		t.Fatalf("revert data lost: %x", res.Return)
	}
	if res.GasLeft == 0 {
		t.Fatal("a revert returns its unused gas")
	}
}

func TestFaults(t *testing.T) {
	cases := []struct {
		name string
		code string
		gas  uint64
		want error
	}{
		{"stack underflow", "01", 100000, ErrStackUnderflow},
		{"invalid jump", "600456", 100000, ErrInvalidJump},
		{"invalid opcode", "fe", 100000, ErrInvalidOpcode},
		{"unsupported opcode", "20", 100000, ErrUnsupportedOpcode},
		{"out of gas", "6001600101", 1, ErrOutOfGas},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Execute(Config{Code: code(t, tc.code), Gas: tc.gas})
			if !errors.Is(res.Err, tc.want) {
				t.Fatalf("got %v, want %v", res.Err, tc.want)
			}
			if res.GasLeft != 0 {
				t.Fatalf("a fault consumes all gas, %d left", res.GasLeft)
			}
		})
	}
}

func TestJumpIntoPushDataIsRejected(t *testing.T) {
	// PUSH1 4 then JUMP: the 0x5b at pc 2 is PUSH data, not an instruction.
	p := newProg()
	p.op(0x60, 0x04, 0x56, 0x5b)
	res := Execute(Config{Code: p.bytes, Gas: 100000})
	if !errors.Is(res.Err, ErrInvalidJump) {
		t.Fatalf("got %v, want ErrInvalidJump", res.Err)
	}
}

func TestCalldata(t *testing.T) {
	calldata := make([]byte, 32)
	calldata[31] = 7
	res := Execute(Config{Code: code(t, "600035"+returnTop), Calldata: calldata, Gas: 100000})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if !bytes.Equal(res.Return, calldata) {
		t.Fatalf("calldata did not come back: %x", res.Return)
	}
	// CALLDATASIZE of a 3-byte input.
	res = Execute(Config{Code: code(t, "36"+returnTop), Calldata: []byte{1, 2, 3}, Gas: 100000})
	if value(t, res).Cmp(big.NewInt(3)) != 0 {
		t.Fatalf("CALLDATASIZE should be 3, got %v", value(t, res))
	}
}

func TestGasIsChargedAndReported(t *testing.T) {
	// PUSH1 2, PUSH1 3, ADD, STOP: 3 + 3 + 3 gas.
	res := run(t, "600260030100", 100)
	if res.GasUsed != 9 {
		t.Fatalf("expected 9 gas, got %d", res.GasUsed)
	}
	if res.GasUsed+res.GasLeft != 100 {
		t.Fatalf("gas accounting does not add up: %d + %d", res.GasUsed, res.GasLeft)
	}
	// Memory expansion is charged: a 64-byte write costs more than a 32-byte one.
	small := run(t, "6000600052", 100000)
	large := run(t, "6000602052", 100000)
	if large.GasUsed <= small.GasUsed {
		t.Fatalf("writing further out should cost more: %d vs %d", large.GasUsed, small.GasUsed)
	}
}
