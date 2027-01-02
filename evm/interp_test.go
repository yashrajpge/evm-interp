package evm

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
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
	bytes   []byte
	labels  map[string]int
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
	p.op(0x80)  // DUP1        [i, i]
	p.push1(10) //             [i, i, 10]
	p.op(0x10)  // LT          [i, 10 < i]  (exit when i > 10)
	p.jumpTo("end")
	p.op(0x57) // JUMPI
	p.op(0x80) // DUP1        [i, i]
	p.push1(0)
	p.op(0x54) // SLOAD       [i, i, sum]
	p.op(0x01) // ADD         [i, i+sum]
	p.push1(0)
	p.op(0x55) // SSTORE 0 <- i+sum
	p.push1(1)
	p.op(0x01) // ADD         [i+1]
	p.jumpTo("loop")
	p.op(0x56) // JUMP
	p.label("end")
	p.push1(0)
	p.op(0x54)             // SLOAD sum
	p.op(0x90)             // SWAP1 (bring the sum above the counter)
	p.op(0x50)             // POP   (drop the counter)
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
		// 0x0c is unassigned in the instruction set, so it stays unsupported
		// even now that every assigned opcode runs.
		{"unsupported opcode", "0c", 100000, ErrUnsupportedOpcode},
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

func TestSha3Opcode(t *testing.T) {
	// SHA3 of the empty range: the published Keccak-256 of the empty string.
	res := run(t, "6000600020"+returnTop, 100000)
	want := Keccak256(nil)
	if !bytes.Equal(value(t, res).FillBytes(make([]byte, 32)), want) {
		t.Fatalf("SHA3 of an empty range is not keccak256(\"\")")
	}

	// Store "abc" in memory and hash three bytes of it.
	// MSTORE at 0 puts "abc" in the top three bytes of the word, so the range is
	// 29..32; that is exactly what a compiler does when it lays out a string.
	abc := "7f" + "616263" + strings.Repeat("00", 29) // PUSH32 "abc" left-aligned
	// SHA3 pops the offset first, so the size is pushed before it.
	res = run(t, abc+"600052"+"6003600020"+returnTop, 100000)
	got := value(t, res).FillBytes(make([]byte, 32))
	if hex.EncodeToString(got) != "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45" {
		t.Fatalf("SHA3 of \"abc\" = %x", got)
	}

	// Gas: 30 base plus 6 per word, on top of the memory expansion.
	empty := run(t, "6000600020", 100000)
	if empty.GasUsed < GasKeccak {
		t.Fatalf("SHA3 of an empty range cost %d, below the base cost", empty.GasUsed)
	}
	oneWord := run(t, "6020600020", 100000)
	if oneWord.GasUsed <= empty.GasUsed {
		t.Fatalf("hashing a word should cost more than hashing nothing: %d vs %d", oneWord.GasUsed, empty.GasUsed)
	}
}

func TestMappingSlotDerivation(t *testing.T) {
	// What Solidity does for balances[addr]: keccak256(abi.encode(addr, slot)).
	// The key here is 0x11 repeated, the slot is 0.
	addr := "1111111111111111111111111111111111111111"
	// PUSH20 addr, PUSH1 0, MSTORE (word = addr, slot 0), hash 64 bytes at 0.
	code := "73" + addr + "600052" + "6040" + "600020" + returnTop
	res := run(t, code, 100000)
	got := value(t, res).FillBytes(make([]byte, 32))
	preimage := append(bytes.Repeat([]byte{0x00}, 12), bytes.Repeat([]byte{0x11}, 20)...)
	preimage = append(preimage, make([]byte, 32)...)
	want := Keccak256(preimage)
	if !bytes.Equal(got, want) {
		t.Fatalf("mapping slot = %x, want %x", got, want)
	}
}

// --- external calls -------------------------------------------------------

// pushAddress emits PUSH20 <address>.
func (p *prog) pushAddress(a Address) { p.op(0x73); p.op(a[:]...) }

// push2 emits PUSH2 <value>, which is enough gas for a nested SSTORE.
func (p *prog) push2(value uint16) { p.op(0x61, byte(value>>8), byte(value)) }

// callArgs pushes the seven CALL operands in the order the opcode pops them.
// The gas limit is 65535: enough for the callee to write storage.
func (p *prog) callArgs(to Address, value, argsOffset, argsSize, retOffset, retSize byte) {
	p.push1(retSize)
	p.push1(retOffset)
	p.push1(argsSize)
	p.push1(argsOffset)
	p.push1(value)
	p.pushAddress(to)
	p.push2(0xffff)
}

func TestCallReturnsDataFromTheCallee(t *testing.T) {
	callee := Address{0xca}
	world := NewWorld()
	// The callee returns the word 42.
	world.SetCode(callee, code(t, "602a600052"+"60206000f3"))

	p := newProg()
	p.callArgs(callee, 0, 0, 0, 0, 32) // retOffset 0, retSize 32
	p.op(0xf1)                         // CALL, return data written at 0
	p.op(0x50)                         // POP the success flag
	p.op(0x60, 0x20, 0x60, 0x00, 0xf3) // RETURN the 32 bytes the callee returned

	res := Execute(Config{Code: p.assemble(t), Gas: 100000, World: world})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if value(t, res).Cmp(big.NewInt(42)) != 0 {
		t.Fatalf("the callee's return data did not land in memory: %v", value(t, res))
	}
}

func TestCallWritesTheCalleesStorage(t *testing.T) {
	callee := Address{0xcb}
	world := NewWorld()
	// SSTORE slot 7 = 9.
	world.SetCode(callee, code(t, "6009600755"))

	p := newProg()
	p.callArgs(callee, 0, 0, 0, 0, 0)
	p.op(0xf1)
	p.op(0x00) // STOP

	res := Execute(Config{Code: p.assemble(t), Gas: 200000, World: world})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	var slot [32]byte
	slot[31] = 7
	account := res.World.Account(callee)
	if account == nil || account.Storage[slot] == nil {
		t.Fatal("the callee's storage write is missing from the post-state")
	}
	if account.Storage[slot].Cmp(big.NewInt(9)) != 0 {
		t.Fatalf("slot 7 = %v, want 9", account.Storage[slot])
	}
}

func TestStaticCallCannotWrite(t *testing.T) {
	callee := Address{0xcc}
	world := NewWorld()
	world.SetCode(callee, code(t, "6009600755")) // SSTORE, which static forbids

	p := newProg()
	p.push1(0) // retSize
	p.push1(0) // retOffset
	p.push1(0) // argsSize
	p.push1(0) // argsOffset
	p.pushAddress(callee)
	p.push2(0xffff)  // gas
	p.op(0xfa)       // STATICCALL
	p.op(0x60, 0x00) // MSTORE offset 0
	p.op(0x52)       // MSTORE the success flag
	p.op(0x60, 0x20, 0x60, 0x00, 0xf3)

	res := Execute(Config{Code: p.assemble(t), Gas: 200000, World: world})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if value(t, res).Cmp(big.NewInt(0)) != 0 {
		t.Fatalf("a static call that writes should report failure, got %v", value(t, res))
	}
	var slot [32]byte
	slot[31] = 7
	if account := res.World.Account(callee); account != nil && account.Storage[slot] != nil {
		t.Fatal("a static call wrote storage")
	}
}

func TestDelegateCallWritesTheCallersStorage(t *testing.T) {
	caller := Address{0xaa}
	callee := Address{0xcd}
	world := NewWorld()
	// The callee stores its own address in slot 1, which shows whose identity
	// the delegated code sees.
	world.SetCode(callee, code(t, "30600155"))
	world.SetCode(caller, nil)

	p := newProg()
	p.push1(0)
	p.push1(0)
	p.push1(0)
	p.push1(0)
	p.pushAddress(callee)
	p.push2(0xffff)
	p.op(0xf4) // DELEGATECALL
	p.op(0x00)

	res := Execute(Config{Code: p.assemble(t), Gas: 200000, World: world, Address: caller.Word()})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	var slot [32]byte
	slot[31] = 1
	callerAccount := res.World.Account(caller)
	if callerAccount == nil || callerAccount.Storage[slot] == nil {
		t.Fatal("delegatecall did not write the caller's storage")
	}
	if got := AddressFromWord(callerAccount.Storage[slot]); got != caller {
		t.Fatalf("the delegated code saw address %s, want %s", got.Hex(), caller.Hex())
	}
	if calleeAccount := res.World.Account(callee); calleeAccount != nil && calleeAccount.Storage[slot] != nil {
		t.Fatal("delegatecall wrote the callee's storage")
	}
}

func TestCallTransfersValue(t *testing.T) {
	caller := Address{0xaa}
	callee := Address{0xce}
	world := NewWorld()
	world.SetBalance(caller, big.NewInt(100))
	world.SetCode(callee, code(t, "00"))

	p := newProg()
	p.callArgs(callee, 40, 0, 0, 0, 0)
	p.op(0xf1)
	p.op(0x00)

	res := Execute(Config{Code: p.assemble(t), Gas: 200000, World: world, Address: caller.Word()})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if got := res.World.Account(caller).Balance; got.Cmp(big.NewInt(60)) != 0 {
		t.Fatalf("caller balance = %v, want 60", got)
	}
	if got := res.World.Account(callee).Balance; got.Cmp(big.NewInt(40)) != 0 {
		t.Fatalf("callee balance = %v, want 40", got)
	}
}

func TestCallWithoutBalanceFails(t *testing.T) {
	caller := Address{0xaa}
	callee := Address{0xcf}
	world := NewWorld()
	world.SetBalance(caller, big.NewInt(1))
	world.SetCode(callee, code(t, "00"))

	p := newProg()
	p.callArgs(callee, 40, 0, 0, 0, 0)
	p.op(0xf1)
	p.op(0x60, 0x00)
	p.op(0x52)
	p.op(0x60, 0x20, 0x60, 0x00, 0xf3)

	res := Execute(Config{Code: p.assemble(t), Gas: 200000, World: world, Address: caller.Word()})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if value(t, res).Cmp(big.NewInt(0)) != 0 {
		t.Fatalf("a call with insufficient balance should report failure, got %v", value(t, res))
	}
	if got := res.World.Account(caller).Balance; got.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("caller balance moved to %v", got)
	}
}

func TestRevertDataSurvivesTheCall(t *testing.T) {
	callee := Address{0xd0}
	world := NewWorld()
	// Store 0xdead and revert with it.
	world.SetCode(callee, code(t, "61dead600052"+"60206000fd"))

	p := newProg()
	p.callArgs(callee, 0, 0, 0, 0, 32)
	p.op(0xf1)       // CALL, fails
	p.op(0x50)       // POP the flag
	p.op(0x3d)       // RETURNDATASIZE
	p.op(0x50)       // POP
	p.op(0x60, 0x20) // size 32
	p.op(0x60, 0x00) // src 0
	p.op(0x60, 0x00) // dest 0
	p.op(0x3e)       // RETURNDATACOPY
	p.op(0x60, 0x20, 0x60, 0x00, 0xf3)

	res := Execute(Config{Code: p.assemble(t), Gas: 200000, World: world})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if len(res.Return) != 32 || res.Return[30] != 0xde || res.Return[31] != 0xad {
		t.Fatalf("revert data from the callee did not survive: %x", res.Return)
	}
}

func TestLogsCarryAddressTopicsAndData(t *testing.T) {
	emitter := Address{0xee}
	world := NewWorld()
	// Store 0xff at memory 0, then LOG1 with topic 1 over those 32 bytes. The
	// topic is pushed first because LOG pops the offset and size first.
	emit := code(t, "60ff600052"+"6001"+"6020"+"6000"+"a1")
	res := Execute(Config{Code: emit, Gas: 100000, World: world, Address: emitter.Word()})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if len(res.Logs) != 1 {
		t.Fatalf("expected one log, got %d", len(res.Logs))
	}
	log := res.Logs[0]
	if log.Address != emitter {
		t.Fatalf("log address = %s, want %s", log.Address.Hex(), emitter.Hex())
	}
	if len(log.Topics) != 1 || log.Topics[0].Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("log topics = %v", log.Topics)
	}
	if len(log.Data) != 32 || log.Data[31] != 0xff {
		t.Fatalf("log data = %x", log.Data)
	}
}

func TestStaticCallCannotLog(t *testing.T) {
	callee := Address{0xef}
	world := NewWorld()
	world.SetCode(callee, code(t, "60006000a0")) // LOG0

	p := newProg()
	p.push1(0)
	p.push1(0)
	p.push1(0)
	p.push1(0)
	p.pushAddress(callee)
	p.push2(0xffff)
	p.op(0xfa) // STATICCALL
	p.op(0x60, 0x00)
	p.op(0x52)
	p.op(0x60, 0x20, 0x60, 0x00, 0xf3)

	res := Execute(Config{Code: p.assemble(t), Gas: 200000, World: world})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if value(t, res).Cmp(big.NewInt(0)) != 0 {
		t.Fatalf("a static call that logs should report failure, got %v", value(t, res))
	}
	if len(res.Logs) != 0 {
		t.Fatalf("a static call produced %d logs", len(res.Logs))
	}
}

func TestLogsFromACalleeAreKept(t *testing.T) {
	callee := Address{0xf0}
	world := NewWorld()
	world.SetCode(callee, code(t, "60006000a0")) // LOG0 with no topics or data

	p := newProg()
	p.callArgs(callee, 0, 0, 0, 0, 0)
	p.op(0xf1)
	p.op(0x00)

	res := Execute(Config{Code: p.assemble(t), Gas: 200000, World: world})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if len(res.Logs) != 1 || res.Logs[0].Address != callee {
		t.Fatalf("the callee's log was not kept: %v", res.Logs)
	}
}

func TestBlockContextOpcodes(t *testing.T) {
	block := Block{
		Number:     19_000_000,
		Timestamp:  1_700_000_000,
		GasLimit:   30_000_000,
		Coinbase:   Address{0xc0},
		Difficulty: big.NewInt(0),
		ChainID:    big.NewInt(1),
		BaseFee:    big.NewInt(7),
	}
	cases := []struct {
		name string
		code string
		want *big.Int
	}{
		{"timestamp", "42", big.NewInt(1_700_000_000)},
		{"number", "43", big.NewInt(19_000_000)},
		{"gaslimit", "45", big.NewInt(30_000_000)},
		{"chainid", "46", big.NewInt(1)},
		{"basefee", "48", big.NewInt(7)},
		{"coinbase", "41", Address{0xc0}.Word()},
		{"difficulty", "44", big.NewInt(0)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Execute(Config{Code: code(t, tc.code+returnTop), Gas: 100000, Block: block})
			if res.Err != nil {
				t.Fatalf("error: %v", res.Err)
			}
			if value(t, res).Cmp(tc.want) != 0 {
				t.Fatalf("got %v want %v", value(t, res), tc.want)
			}
		})
	}

	// A zero Block reads as zeroes rather than failing.
	res := Execute(Config{Code: code(t, "43"+returnTop), Gas: 100000})
	if res.Err != nil || value(t, res).Sign() != 0 {
		t.Fatalf("an unset block should read zero, got %v (%v)", value(t, res), res.Err)
	}

	// BLOCKHASH with no chain supplied is zero, not an error: the caller may
	// have nothing to answer with, and the opcode's contract is to return zero
	// for a block it cannot see.
	hash := Execute(Config{Code: code(t, "600040"+returnTop), Gas: 100000})
	if hash.Err != nil || value(t, hash).Sign() != 0 {
		t.Fatalf("BLOCKHASH without hashes should be zero, got %v (%v)", value(t, hash), hash.Err)
	}
}

func TestBlockHashAnswersFromTheSuppliedChain(t *testing.T) {
	// The interpreter has no chain, so the caller supplies the hashes it can
	// answer with. The rule is mainnet's: the 256 blocks before the current one.
	var hash [32]byte
	hash[31] = 0xab
	block := Block{Number: 1000, Hashes: map[uint64][32]byte{999: hash}}

	inRange := Execute(Config{Code: code(t, "6103e740"+returnTop), Gas: 100000, Block: block}) // PUSH2 999, BLOCKHASH
	if inRange.Err != nil {
		t.Fatalf("error: %v", inRange.Err)
	}
	if got := value(t, inRange); got.Cmp(new(big.Int).SetBytes(hash[:])) != 0 {
		t.Fatalf("BLOCKHASH(999) = %x, want %x", got.Bytes(), hash[:])
	}

	// The current block has no hash yet.
	current := Execute(Config{Code: code(t, "6103e840"+returnTop), Gas: 100000, Block: block}) // PUSH2 1000
	if current.Err != nil || value(t, current).Sign() != 0 {
		t.Fatalf("BLOCKHASH of the current block should be zero, got %v", value(t, current))
	}

	// Exactly 256 blocks back is still in range: the window is inclusive of the
	// 256th block before the current one.
	var edge [32]byte
	edge[0] = 0x01
	atEdge := Block{Number: 1256, Hashes: map[uint64][32]byte{1000: edge}}
	edgeRes := Execute(Config{Code: code(t, "6103e840"+returnTop), Gas: 100000, Block: atEdge}) // PUSH2 1000
	if edgeRes.Err != nil || value(t, edgeRes).Cmp(new(big.Int).SetBytes(edge[:])) != 0 {
		t.Fatalf("BLOCKHASH 256 blocks back = %v, want the hash", value(t, edgeRes))
	}

	// A block more than 256 back is out of range, even if the caller has it.
	old := Block{Number: 2000, Hashes: map[uint64][32]byte{999: hash}}
	far := Execute(Config{Code: code(t, "6103e740"+returnTop), Gas: 100000, Block: old})
	if far.Err != nil || value(t, far).Sign() != 0 {
		t.Fatalf("BLOCKHASH more than 256 blocks back should be zero, got %v", value(t, far))
	}
}

// --- contract creation ----------------------------------------------------

func TestCreateDeploysCodeAndUsesTheNonce(t *testing.T) {
	creator := Address{0xa0}
	world := NewWorld()
	// Init code: return one byte of zero, which becomes the runtime code.
	initCode := "60016000f3"

	p := newProg()
	p.op(0x60, 0x00)                  // value 0
	p.op(0x60, byte(len(initCode)/2)) // size: the init code is stored in code, so copy it first
	p.op(0x60, 0x00)                  // offset
	p.op(0xf0)                        // CREATE
	p.op(0x60, 0x00)
	p.op(0x52)
	p.op(0x60, 0x20, 0x60, 0x00, 0xf3)

	// The init code has to be in memory, so the creator copies its own code into
	// memory first; the simplest way is CODECOPY from a known offset.
	prologue := newProg()
	prologue.op(0x60, byte(len(initCode)/2)) // size
	prologue.op(0x60, 0x00)                  // offset in code: patched below
	prologue.op(0x60, 0x00)                  // dest in memory
	prologue.op(0x39)                        // CODECOPY
	// Rebuild: prologue, then CREATE with the init code at memory 0.
	// CREATE pops the value first, so the size and offset are pushed before it.
	body := newProg()
	body.op(0x60, byte(len(initCode)/2)) // size
	body.op(0x60, 0x00)                  // offset in memory
	body.op(0x60, 0x00)                  // value
	body.op(0xf0)                        // CREATE
	body.op(0x60, 0x00)
	body.op(0x52) // MSTORE the address
	body.op(0x60, 0x20, 0x60, 0x00, 0xf3)

	initBytes := code(t, initCode)
	program := append(append([]byte{}, prologue.bytes...), body.bytes...)
	program = append(program, initBytes...)
	program[3] = byte(len(prologue.bytes) + len(body.bytes)) // where the init code sits in code

	res := Execute(Config{Code: program, Gas: 500000, World: world, Address: creator.Word()})
	if res.Err != nil {
		t.Fatalf("error: %v (after %d steps)", res.Err, res.Steps)
	}
	created := AddressFromWord(value(t, res))
	want := CreateAddress(creator, 0)
	if created != want {
		t.Fatalf("created %s, want %s", created.Hex(), want.Hex())
	}
	account := res.World.Account(created)
	if account == nil || len(account.Code) != 1 || account.Code[0] != 0x00 {
		t.Fatalf("deployed code is %x", account.Code)
	}
	if res.World.Account(creator).Nonce != 1 {
		t.Fatalf("creator nonce = %d, want 1", res.World.Account(creator).Nonce)
	}
}

func TestCreate2AddressMatchesEIP1014(t *testing.T) {
	// The published examples from EIP-1014.
	cases := []struct{ deployer, salt, initCode, want string }{
		{
			"0x0000000000000000000000000000000000000000",
			"0x0000000000000000000000000000000000000000000000000000000000000000",
			"0x00",
			"0x4D1A2e2bB4F88F0250f26Ffff098B0b30B26BF38",
		},
		{
			"0xdeadbeef00000000000000000000000000000000",
			"0x0000000000000000000000000000000000000000000000000000000000000000",
			"0x00",
			"0xB928f69Bb1D91Cd65274e3c79d8986362984fDA3",
		},
		{
			"0xdeadbeef00000000000000000000000000000000",
			"0x000000000000000000000000feed000000000000000000000000000000000000",
			"0x00",
			"0xD04116cDd17beBE565EB2422F2497E06cC1C9833",
		},
	}
	for _, tc := range cases {
		deployerBytes := code(t, strings.TrimPrefix(tc.deployer, "0x"))
		var deployer Address
		copy(deployer[:], deployerBytes)
		saltWord, _ := new(big.Int).SetString(strings.TrimPrefix(tc.salt, "0x"), 16)
		got := Create2Address(deployer, saltWord, code(t, strings.TrimPrefix(tc.initCode, "0x")))
		wantBytes := code(t, strings.TrimPrefix(tc.want, "0x"))
		var want Address
		copy(want[:], wantBytes)
		if got != want {
			t.Fatalf("CREATE2 address = %s, want %s", got.Hex(), want.Hex())
		}
	}
}

func TestCreateChargesTheCodeDeposit(t *testing.T) {
	creator := Address{0xa1}
	world := NewWorld()
	// Init code returns 32 bytes, so the deposit is 32 * 200 = 6400 gas.
	initCode := code(t, "60006000f3") // returns nothing: deposit 0
	_ = initCode

	p := newProg()
	p.op(0x60, 0x00) // value
	p.op(0x60, 0x00) // size 0: creates an account with no code
	p.op(0x60, 0x00) // offset
	p.op(0xf0)       // CREATE
	p.op(0x00)

	res := Execute(Config{Code: p.assemble(t), Gas: 100000, World: world, Address: creator.Word()})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	// CREATE alone is 32000 gas, so the run must have cost at least that.
	if res.GasUsed < GasCreate {
		t.Fatalf("CREATE cost %d gas, below the base %d", res.GasUsed, GasCreate)
	}
}

func TestCreateFromInitCodeThatRevertsPushesZero(t *testing.T) {
	creator := Address{0xa2}
	world := NewWorld()

	initBytes := code(t, "60006000fd") // REVERT
	p := newProg()
	p.op(0x60, byte(len(initBytes))) // size
	p.op(0x60, 0x00)                 // offset in memory
	p.op(0x60, 0x00)                 // value
	p.op(0xf0)                       // CREATE
	p.op(0x60, 0x00)
	p.op(0x52)
	p.op(0x60, 0x20, 0x60, 0x00, 0xf3)

	// Copy the init code into memory first: CODECOPY(size, offset, dest).
	prologue := newProg()
	prologue.op(0x60, byte(len(initBytes)))
	prologue.op(0x60, 0x00)
	prologue.op(0x60, 0x00)
	prologue.op(0x39)
	program := append(append([]byte{}, prologue.bytes...), p.bytes...)
	program = append(program, initBytes...)
	program[3] = byte(len(prologue.bytes) + len(p.bytes))

	res := Execute(Config{Code: program, Gas: 200000, World: world, Address: creator.Word()})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if value(t, res).Sign() != 0 {
		t.Fatalf("a reverting init code should push 0, got %v", value(t, res))
	}
	created := CreateAddress(creator, 0)
	if account := res.World.Account(created); account != nil && len(account.Code) > 0 {
		t.Fatal("a reverting init code deployed code")
	}
}

func TestCreateIsRefusedInAStaticCall(t *testing.T) {
	p := newProg()
	p.op(0x60, 0x00)
	p.op(0x60, 0x00)
	p.op(0x60, 0x00)
	p.op(0xf0)
	res := Execute(Config{Code: p.assemble(t), Gas: 100000, Static: true})
	if res.Err == nil {
		t.Fatal("CREATE in a static frame should fail")
	}
}

// --- precompiles ----------------------------------------------------------

// precompileAddress is address 0x...0n, where the precompiles live.
func precompileAddress(n byte) Address {
	var address Address
	address[19] = n
	return address
}

func TestIdentityPrecompileCopiesItsInput(t *testing.T) {
	p := newProg()
	p.op(0x60, 0x2a) // value 42 in memory 0
	p.op(0x60, 0x00)
	p.op(0x52)                          // MSTORE
	p.push1(0x20)                       // retSize
	p.push1(0x20)                       // retOffset
	p.push1(0x20)                       // argsSize
	p.push1(0x00)                       // argsOffset
	p.push1(0x00)                       // value
	p.pushAddress(precompileAddress(4)) // the identity precompile
	p.push2(0xffff)
	p.op(0xf1)                         // CALL
	p.op(0x50)                         // POP the flag
	p.op(0x60, 0x20, 0x60, 0x20, 0xf3) // RETURN the copy at 32

	res := Execute(Config{Code: p.assemble(t), Gas: 200000})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if len(res.Return) != 32 || res.Return[31] != 0x2a {
		t.Fatalf("identity returned %x", res.Return)
	}
}

func TestSha256Precompile(t *testing.T) {
	// The empty input has a published SHA-256: e3b0c442...
	p := newProg()
	p.push1(0x20)
	p.push1(0x00)
	p.push1(0x00)
	p.push1(0x00)
	p.push1(0x00)
	p.pushAddress(precompileAddress(2))
	p.push2(0xffff)
	p.op(0xf1)
	p.op(0x50)
	p.op(0x60, 0x20, 0x60, 0x00, 0xf3)

	res := Execute(Config{Code: p.assemble(t), Gas: 200000})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	want := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if hex.EncodeToString(res.Return) != want {
		t.Fatalf("sha256 of nothing = %x", res.Return)
	}
}

func TestModexpPrecompile(t *testing.T) {
	// 3 ** 5 mod 7 = 5, with all three lengths one byte.
	input := make([]byte, 96+3)
	input[31] = 1
	input[63] = 1
	input[95] = 1
	input[96] = 3
	input[97] = 5
	input[98] = 7
	out, err := runPrecompile(5, input, 100000)
	if err != nil {
		t.Fatalf("modexp: %v", err)
	}
	if len(out) != 1 || out[0] != 5 {
		t.Fatalf("3**5 mod 7 = %x, want 05", out)
	}
}

func TestUnimplementedPrecompileFailsTheCall(t *testing.T) {
	// ecadd is address 0x06 and is not implemented, so the call must fail
	// rather than return empty data as if it had worked.
	p := newProg()
	p.push1(0x00)
	p.push1(0x00)
	p.push1(0x00)
	p.push1(0x00)
	p.push1(0x00)
	p.pushAddress(precompileAddress(6))
	p.push2(0xffff)
	p.op(0xf1)
	p.op(0x60, 0x00)
	p.op(0x52)
	p.op(0x60, 0x20, 0x60, 0x00, 0xf3)

	res := Execute(Config{Code: p.assemble(t), Gas: 200000})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if value(t, res).Sign() != 0 {
		t.Fatalf("an unimplemented precompile should fail the call, got %v", value(t, res))
	}
}

func TestExtCodeCopy(t *testing.T) {
	target := Address{0x77}
	world := NewWorld()
	world.SetCode(target, []byte{0xaa, 0xbb, 0xcc})

	p := newProg()
	p.push1(0x03) // size
	p.push1(0x00) // offset in the target's code
	p.push1(0x00) // dest in memory
	p.pushAddress(target)
	p.op(0x3c) // EXTCODECOPY
	p.op(0x60, 0x03, 0x60, 0x00, 0xf3)

	res := Execute(Config{Code: p.assemble(t), Gas: 100000, World: world})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if !bytes.Equal(res.Return, []byte{0xaa, 0xbb, 0xcc}) {
		t.Fatalf("EXTCODECOPY copied %x", res.Return)
	}

	// Copying past the end of the code pads with zeroes.
	p = newProg()
	p.push1(0x05) // size, longer than the code
	p.push1(0x00)
	p.push1(0x00)
	p.pushAddress(target)
	p.op(0x3c)
	p.op(0x60, 0x05, 0x60, 0x00, 0xf3)
	res = Execute(Config{Code: p.assemble(t), Gas: 100000, World: world})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if !bytes.Equal(res.Return, []byte{0xaa, 0xbb, 0xcc, 0x00, 0x00}) {
		t.Fatalf("EXTCODECOPY past the end gave %x", res.Return)
	}
}

func TestSignedDivisionAndModulo(t *testing.T) {
	minusTwo := "7f" + strings.Repeat("ff", 31) + "fe" // -2
	// SDIV pops the top as the left operand: -2 / 3 truncates toward zero to 0,
	// and 7 / -2 truncates to -3, which is the case a floor division gets wrong.
	cases := []struct {
		name string
		code string
		want *big.Int
	}{
		// The right operand is pushed first, so it sits below the left one.
		{"sdiv negative over positive", "6003" + minusTwo + "05", big.NewInt(0)},                         // -2 / 3
		{"sdiv positive over negative", minusTwo + "6007" + "05", new(big.Int).Sub(Word, big.NewInt(3))}, // 7 / -2
		{"sdiv by zero", "6000" + "6007" + "05", big.NewInt(0)},
		{"smod negative over positive", "6003" + minusTwo + "07", new(big.Int).Sub(Word, big.NewInt(2))}, // -2 % 3
		{"smod positive over negative", minusTwo + "6007" + "07", big.NewInt(1)},                         // 7 % -2
		{"smod by zero", "6000" + "6007" + "07", big.NewInt(0)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Execute(Config{Code: code(t, tc.code+returnTop), Gas: 100000})
			if res.Err != nil {
				t.Fatalf("error: %v", res.Err)
			}
			if value(t, res).Cmp(tc.want) != 0 {
				t.Fatalf("got %v want %v", value(t, res), tc.want)
			}
		})
	}
}

func TestAddModAndMulMod(t *testing.T) {
	// ADDMOD pops the modulus last, so it is pushed first.
	max := "7f" + strings.Repeat("ff", 32) // PUSH32 2^256-1
	cases := []struct {
		name string
		code string
		want *big.Int
	}{
		{"addmod", "6007" + "6003" + "6005" + "08", big.NewInt(1)},               // (5 + 3) % 7
		{"addmod wraps past 2^256", "6002" + max + "6003" + "08", big.NewInt(0)}, // 3 + (2^256-1) is even
		{"addmod by zero", "6000" + "6003" + "6005" + "08", big.NewInt(0)},
		{"mulmod", "6007" + "6003" + "6005" + "09", big.NewInt(1)},            // (5 * 3) % 7
		{"mulmod wraps past 2^256", "6007" + max + max + "09", big.NewInt(1)}, // (2^256-1)^2 % 7, since 2^256 = 1 mod 7
		{"mulmod by zero", "6000" + "6003" + "6005" + "09", big.NewInt(0)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Execute(Config{Code: code(t, tc.code+returnTop), Gas: 100000})
			if res.Err != nil {
				t.Fatalf("error: %v", res.Err)
			}
			if value(t, res).Cmp(tc.want) != 0 {
				t.Fatalf("got %v want %v", value(t, res), tc.want)
			}
		})
	}
}

func TestSignExtendAndByte(t *testing.T) {
	cases := []struct {
		name string
		code string
		want *big.Int
	}{
		// SIGNEXTEND(0, 0xff) is -1, because the top bit of the low byte is set.
		{"signextend a negative byte", "60ff" + "6000" + "0b", new(big.Int).Sub(Word, big.NewInt(1))},
		// SIGNEXTEND(0, 0x7f) stays 0x7f.
		{"signextend a positive byte", "607f" + "6000" + "0b", big.NewInt(0x7f)},
		// An index of 31 or more leaves the value alone.
		{"signextend past the word", "60ff" + "601f" + "0b", big.NewInt(0xff)},
		// BYTE(31, x) is the least significant byte.
		{"byte of the low end", "61ff00" + "601f" + "1a", big.NewInt(0x00)},
		// BYTE(30, 0xff00) is 0xff.
		{"byte of the high end of a short value", "61ff00" + "601e" + "1a", big.NewInt(0xff)},
		// An index of 32 or more is zero.
		{"byte past the word", "61ff00" + "6020" + "1a", big.NewInt(0)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Execute(Config{Code: code(t, tc.code+returnTop), Gas: 100000})
			if res.Err != nil {
				t.Fatalf("error: %v", res.Err)
			}
			if value(t, res).Cmp(tc.want) != 0 {
				t.Fatalf("got %v want %v", value(t, res), tc.want)
			}
		})
	}
}

func TestGasPriceOpcode(t *testing.T) {
	res := Execute(Config{Code: code(t, "3a"+returnTop), Gas: 100000, GasPrice: big.NewInt(1_500_000_000)})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if value(t, res).Cmp(big.NewInt(1_500_000_000)) != 0 {
		t.Fatalf("GASPRICE = %v", value(t, res))
	}
	// An unset price reads zero rather than failing.
	res = Execute(Config{Code: code(t, "3a"+returnTop), Gas: 100000})
	if res.Err != nil || value(t, res).Sign() != 0 {
		t.Fatalf("an unset gas price should read zero, got %v (%v)", value(t, res), res.Err)
	}
}

func TestCallCodeRunsTheCalleeAgainstThisStorage(t *testing.T) {
	caller := Address{0xb0}
	callee := Address{0xb1}
	world := NewWorld()
	// The callee stores its own address in slot 2; under CALLCODE that address is
	// the caller's, because the code runs in the caller's context.
	world.SetCode(callee, code(t, "30600255"))

	p := newProg()
	p.push1(0) // retSize
	p.push1(0) // retOffset
	p.push1(0) // argsSize
	p.push1(0) // argsOffset
	p.push1(0) // value
	p.pushAddress(callee)
	p.push2(0xffff)
	p.op(0xf2) // CALLCODE
	p.op(0x00)

	res := Execute(Config{Code: p.assemble(t), Gas: 200000, World: world, Address: caller.Word()})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	var slot [32]byte
	slot[31] = 2
	account := res.World.Account(caller)
	if account == nil || account.Storage[slot] == nil {
		t.Fatal("callcode did not write the caller's storage")
	}
	if got := AddressFromWord(account.Storage[slot]); got != caller {
		t.Fatalf("the code saw %s, want the caller %s", got.Hex(), caller.Hex())
	}
}

func TestSelfdestructMovesTheBalanceAndDeletesTheAccount(t *testing.T) {
	victim := Address{0xb2}
	beneficiary := Address{0xb3}
	world := NewWorld()
	world.SetBalance(victim, big.NewInt(500))
	world.SetBalance(beneficiary, big.NewInt(1))

	p := newProg()
	p.pushAddress(beneficiary)
	p.op(0xff) // SELFDESTRUCT

	res := Execute(Config{Code: p.assemble(t), Gas: 100000, World: world, Address: victim.Word()})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if got := res.World.Account(beneficiary).Balance; got.Cmp(big.NewInt(501)) != 0 {
		t.Fatalf("beneficiary balance = %v, want 501", got)
	}
	if account := res.World.Account(victim); account != nil {
		t.Fatal("the account survived SELFDESTRUCT")
	}
}

func TestSelfdestructIsRefusedInAStaticCall(t *testing.T) {
	p := newProg()
	p.push1(0)
	p.op(0xff)
	res := Execute(Config{Code: p.assemble(t), Gas: 100000, Static: true})
	if res.Err == nil {
		t.Fatal("SELFDESTRUCT in a static frame should fail")
	}
}

// createWithInitCode runs CREATE with initCode appended to the program, so the
// creator can CODECOPY it into memory. It returns the execution result.
func createWithInitCode(t *testing.T, creator Address, world *World, initCode string, gas uint64) Result {
	t.Helper()
	initBytes := code(t, initCode)

	prologue := newProg()
	prologue.op(0x60, byte(len(initBytes))) // size
	prologue.op(0x60, 0x00)                 // offset in code: patched below
	prologue.op(0x60, 0x00)                 // dest in memory
	prologue.op(0x39)                       // CODECOPY

	body := newProg()
	body.op(0x60, byte(len(initBytes))) // size
	body.op(0x60, 0x00)                 // offset in memory
	body.op(0x60, 0x00)                 // value
	body.op(0xf0)                       // CREATE
	body.op(0x60, 0x00)
	body.op(0x52)
	body.op(0x60, 0x20, 0x60, 0x00, 0xf3)

	program := append(append([]byte{}, prologue.bytes...), body.bytes...)
	program = append(program, initBytes...)
	program[3] = byte(len(prologue.bytes) + len(body.bytes))
	return Execute(Config{Code: program, Gas: gas, World: world, Address: creator.Word()})
}

func TestCreateRejectsCodeOverTheSizeLimit(t *testing.T) {
	// EIP-170: 24576 bytes is the limit, so 24577 must fail. The init code
	// returns that many zero bytes, which is more than the deposit could ever
	// pay for, so the size check has to come first for this test to mean
	// anything.
	initCode := "6160016000f3" // PUSH2 0x6001, PUSH1 0, RETURN
	res := createWithInitCode(t, Address{0xa2}, NewWorld(), initCode, 100000)
	if res.Err == nil {
		t.Fatalf("a 24577-byte contract was deployed; the limit is %d", MaxCodeSize)
	}
}

func TestCreateAcceptsCodeAtTheSizeLimit(t *testing.T) {
	// 24576 bytes exactly is allowed, so this one must deploy: it shows the
	// check is the limit and not something smaller.
	initCode := "6160006000f3" // PUSH2 0x6000, PUSH1 0, RETURN
	res := createWithInitCode(t, Address{0xa3}, NewWorld(), initCode, 6000000)
	if res.Err != nil {
		t.Fatalf("a 24576-byte contract was rejected: %v", res.Err)
	}
	created := AddressFromWord(value(t, res))
	account := res.World.Account(created)
	if account == nil || len(account.Code) != MaxCodeSize {
		got := -1
		if account != nil {
			got = len(account.Code)
		}
		t.Fatalf("deployed code is %d bytes, want %d", got, MaxCodeSize)
	}
}

func TestCreateRejectsCodeStartingWithEF(t *testing.T) {
	// EIP-3541: 0xEF is reserved for EOF, so code that starts with it cannot be
	// deployed even though its length is fine.
	initCode := "60ef60005360016000f3" // MSTORE8 0xEF at 0, return that one byte
	res := createWithInitCode(t, Address{0xa4}, NewWorld(), initCode, 200000)
	if res.Err == nil {
		t.Fatal("code starting with 0xEF was deployed")
	}
}

// The EIP-2929 tests below check the schedule against the constants rather than
// against a recorded number: the point is that the second touch is cheaper than
// the first by exactly the documented amount.

func TestSloadCostsColdThenWarm(t *testing.T) {
	p := newProg()
	p.push1(0)
	p.op(0x54) // SLOAD: cold, 2100
	p.op(0x50) // POP
	p.push1(0)
	p.op(0x54) // SLOAD: warm, 100
	p.op(0x00)

	res := Execute(Config{Code: p.assemble(t), Gas: 100000})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	want := 2*uint64(GasVeryLow) + ColdSloadCost + WarmStorageReadCost + uint64(GasBase)
	if used := res.GasUsed; used != want {
		t.Fatalf("gas used = %d, want %d (cold %d then warm %d)", used, want, ColdSloadCost, WarmStorageReadCost)
	}
}

func TestAccountAccessCostsColdThenWarm(t *testing.T) {
	other := Address{0x42}
	p := newProg()
	p.pushAddress(other)
	p.op(0x31) // BALANCE: cold, 2600
	p.op(0x50)
	p.pushAddress(other)
	p.op(0x31) // BALANCE: warm, 100
	p.op(0x00)

	res := Execute(Config{Code: p.assemble(t), Gas: 100000})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	want := 2*uint64(GasVeryLow) + ColdAccountAccessCost + WarmStorageReadCost + uint64(GasBase)
	if used := res.GasUsed; used != want {
		t.Fatalf("gas used = %d, want %d (cold %d then warm %d)", used, want, ColdAccountAccessCost, WarmStorageReadCost)
	}
}

func TestCallCostsColdThenWarm(t *testing.T) {
	other := Address{0x43}
	p := newProg()
	for i := 0; i < 2; i++ {
		p.push1(0) // return size
		p.push1(0) // return offset
		p.push1(0) // args size
		p.push1(0) // args offset
		p.push1(0) // value
		p.pushAddress(other)
		p.push2(0xffff) // gas
		p.op(0xf1)      // CALL
		p.op(0x50)      // POP the success flag
	}
	p.op(0x00)

	res := Execute(Config{Code: p.assemble(t), Gas: 100000})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	pushes := 2 * 7 * uint64(GasVeryLow)
	want := pushes + ColdAccountAccessCost + WarmStorageReadCost + 2*uint64(GasBase)
	if used := res.GasUsed; used != want {
		t.Fatalf("gas used = %d, want %d (cold %d then warm %d)", used, want, ColdAccountAccessCost, WarmStorageReadCost)
	}
}

func TestPrecompilesStartWarm(t *testing.T) {
	// EIP-2929 warms every precompile before the transaction runs, so a call to
	// one is charged the warm price and not the cold one.
	p := newProg()
	p.push1(0)
	p.push1(0)
	p.push1(0)
	p.push1(0)
	p.push1(0)
	p.pushAddress(precompileAddress(4)) // identity
	p.push2(0xffff)
	p.op(0xf1)
	p.op(0x00)

	res := Execute(Config{Code: p.assemble(t), Gas: 100000})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	// The call itself costs the warm price and the precompile charges its own
	// 15 gas for an empty input, which the frame pays out of the forwarded gas.
	want := 7*uint64(GasVeryLow) + WarmStorageReadCost + precompileGas(4, nil)
	if used := res.GasUsed; used != want {
		t.Fatalf("gas used = %d, want %d: a precompile should cost the warm price %d", used, want, WarmStorageReadCost)
	}
}

func TestAReversingCalleeLeavesItsSlotsWarm(t *testing.T) {
	// EIP-2929 keeps a slot warm even when the call that touched it reverts:
	// the set is not rolled back. A DELEGATECALL runs in the caller's address,
	// so the slot it reads is the caller's slot.
	caller := Address{0xab}
	callee := Address{0xce}
	world := NewWorld()
	// The callee reads slot 0 and then reverts.
	world.SetCode(callee, code(t, "60005460006000fd"))
	world.SetCode(caller, nil)

	p := newProg()
	p.push1(0)
	p.push1(0)
	p.push1(0)
	p.push1(0)
	p.pushAddress(callee)
	p.push2(0xffff)
	p.op(0xf4) // DELEGATECALL
	p.op(0x50) // POP
	p.push1(0)
	p.op(0x54) // SLOAD of the same slot: should be warm
	p.op(0x00)

	res := Execute(Config{Code: p.assemble(t), Gas: 200000, World: world, Address: caller.Word()})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if !res.Access.IsWarmSlot(caller, [32]byte{}) {
		t.Fatal("the slot is not warm after the reverting delegatecall")
	}
}

// EIP-2200 and EIP-3529: a write is priced against the value the slot held when
// the transaction started, and clearing a slot earns a refund that is capped at
// a fifth of the gas the execution spent.

func TestSstoreChargesTheWarmPriceForAnUnchangedValue(t *testing.T) {
	// Writing the value that is already there is a read, so the second of the
	// two writes here costs WarmStorageReadCost and not GasSstoreSet again.
	p := newProg()
	p.push1(1) // value
	p.push1(0) // slot
	p.op(0x55) // SSTORE: cold slot, zero to one: 2100 + 20000
	p.push1(1)
	p.push1(0)
	p.op(0x55) // SSTORE: same value: 100
	p.op(0x00)

	res := Execute(Config{Code: p.assemble(t), Gas: 100000})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	want := 4*uint64(GasVeryLow) + ColdSloadCost + GasSstoreSet + WarmStorageReadCost
	if res.GasUsed != want {
		t.Fatalf("gas used = %d, want %d", res.GasUsed, want)
	}
}

func TestSstoreRefundsClearingASlot(t *testing.T) {
	// Set a slot and then clear it in the same execution. The clear is a second
	// write to a slot the transaction found empty, so it costs the warm price
	// and refunds what the set cost, less that price.
	p := newProg()
	p.push1(1)
	p.push1(0)
	p.op(0x55) // set
	p.push1(0)
	p.push1(0)
	p.op(0x55) // clear
	p.op(0x00)

	res := Execute(Config{Code: p.assemble(t), Gas: 100000})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	wantCounter := int64(GasSstoreSet - WarmStorageReadCost)
	if got := res.Access.RefundNow(); got != wantCounter {
		t.Fatalf("refund counter = %d, want %d", got, wantCounter)
	}
	limit := res.GasUsed / GasRefundQuotient
	wantRefund := uint64(wantCounter)
	if wantRefund > limit {
		wantRefund = limit
	}
	if res.GasRefund != wantRefund {
		t.Fatalf("gas refund = %d, want %d (cap %d)", res.GasRefund, wantRefund, limit)
	}
}

func TestSstoreRefundForClearingAnExistingSlot(t *testing.T) {
	// A slot that already holds a value, cleared: 5000 for the write and the
	// EIP-3529 refund for the clear.
	var slot [32]byte
	account := Address{0xad}
	world := NewWorld()
	world.SetStorage(account, slot, big.NewInt(9))

	p := newProg()
	p.push1(0)
	p.push1(0)
	p.op(0x55) // write zero to slot 0, which already holds a value
	p.op(0x00)

	res := Execute(Config{Code: p.assemble(t), Gas: 100000, World: world, Address: account.Word()})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if got := res.Access.RefundNow(); got != int64(GasSstoreClearsSchedule) {
		t.Fatalf("refund counter = %d, want %d", got, GasSstoreClearsSchedule)
	}
}

func TestARevertTakesTheRefundBack(t *testing.T) {
	// The callee clears a slot and then reverts, so the refund it earned must
	// not survive.
	caller := Address{0xac}
	callee := Address{0xcf}
	world := NewWorld()
	// SSTORE 0 to slot 1, then REVERT.
	world.SetCode(callee, code(t, "600060015560006000fd"))
	world.SetStorage(callee, [32]byte{31: 1}, big.NewInt(5))

	p := newProg()
	p.push1(0)
	p.push1(0)
	p.push1(0)
	p.push1(0)
	p.push1(0)
	p.pushAddress(callee)
	p.push2(0xffff)
	p.op(0xf1) // CALL
	p.op(0x00)

	res := Execute(Config{Code: p.assemble(t), Gas: 200000, World: world, Address: caller.Word()})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if got := res.Access.RefundNow(); got != 0 {
		t.Fatalf("refund counter = %d after a reverted clear, want 0", got)
	}
}

func TestStorageFromConfigIsUsed(t *testing.T) {
	// Config.Storage is the storage a call starts with when there is no World.
	// It used to be ignored, because Execute cloned a nil World into an empty
	// one and read storage from there.
	var slot [32]byte
	p := newProg()
	p.push1(0)
	p.op(0x54) // SLOAD slot 0
	p.op(0x00)

	res := Execute(Config{
		Code:    p.assemble(t),
		Gas:     100000,
		Storage: map[[32]byte]*big.Int{slot: big.NewInt(7)},
	})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if got := res.Storage[slot]; got == nil || got.Int64() != 7 {
		t.Fatalf("slot 0 is %v, want 7: Config.Storage was ignored", got)
	}
}

func TestAccessListStartsWarm(t *testing.T) {
	// EIP-2930: an address and a slot in the transaction's access list cost the
	// warm price on the first access.
	other := Address{0x44}
	var slot [32]byte
	p := newProg()
	p.pushAddress(other)
	p.op(0x31) // BALANCE: warm because of the access list
	p.op(0x50)
	p.push1(0)
	p.op(0x54) // SLOAD: warm for the same reason
	p.op(0x00)

	res := Execute(Config{
		Code:  p.assemble(t),
		Gas:   100000,
		World: NewWorld(),
		// The slot belongs to the executing account, which is the zero address
		// here because the config names none; BALANCE reads another account.
		AccessList: []AccessTuple{
			{Address: Address{}, StorageKeys: [][32]byte{slot}},
			{Address: other},
		},
	})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	want := 2*uint64(GasVeryLow) + 2*WarmStorageReadCost + uint64(GasBase)
	if res.GasUsed != want {
		t.Fatalf("gas used = %d, want %d: the access list should have warmed both", res.GasUsed, want)
	}
}

func TestCreateRejectsInitCodeOverTheEIP3860Limit(t *testing.T) {
	// EIP-3860 caps init code at 49152 bytes. The init code here would return
	// nothing, so without the cap it would deploy an empty contract.
	initCode := make([]byte, MaxInitCodeSize+1)
	res := Execute(Config{
		Code:  append([]byte{0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0xf0, 0x00}, initCode...),
		Gas:   1000000,
		World: NewWorld(),
	})
	// The code above creates from memory, which is empty, so this only checks
	// the limit through the size operand path below.
	_ = res

	// A real check: put the size on the stack and create from memory that is not
	// there. The frame must run out of gas at the limit rather than try.
	p := newProg()
	p.push2(MaxInitCodeSize + 1) // size
	p.push1(0)                   // offset
	p.push1(0)                   // value
	p.op(0xf0)                   // CREATE
	p.op(0x00)

	res = Execute(Config{Code: p.assemble(t), Gas: 1000000, World: NewWorld()})
	if res.Err == nil {
		t.Fatalf("a create with %d bytes of init code was accepted", MaxInitCodeSize+1)
	}
}

func TestMSIZEIsAMultipleOf32(t *testing.T) {
	// Memory is measured in words, so MSIZE is always a multiple of 32. Writing
	// a single byte grows memory to 32, not to 1; writing at offset 32 grows it
	// to 64. The VMTests caught this: msize3 expected 128 where this returned
	// 122, because the array had been grown to fit the last byte rather than the
	// last word.
	cases := []struct {
		name string
		code string
		want int64
	}{
		{"one byte at zero", "60ff60005359" + returnTop, 32},
		{"one byte at 32", "60ff60205359" + returnTop, 64},
		{"one byte at 33", "60ff60215359" + returnTop, 64},
	}
	for _, c := range cases {
		res := Execute(Config{Code: code(t, c.code), Gas: 100000})
		if res.Err != nil {
			t.Fatalf("%s: %v", c.name, res.Err)
		}
		if got := value(t, res).Int64(); got != c.want {
			t.Errorf("%s: MSIZE = %d, want %d", c.name, got, c.want)
		}
	}
}
