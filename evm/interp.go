// Package evm executes EVM bytecode: a 256-bit stack machine with memory,
// storage, calldata and gas, written from scratch with no dependencies.
//
// What it is: a single-call interpreter. It runs contract code the way the EVM
// would for one message call and reports the return data, the storage writes,
// the gas used and, when the code faults, why. What it is not is stated in the
// README: no external calls, no logs, no keccak yet, and a gas schedule that is
// exact where the tests pin it and approximate elsewhere.
package evm

import (
	"errors"
	"fmt"
	"math/big"
)

// Word is 2^256, the size of an EVM word.
var Word = new(big.Int).Lsh(big.NewInt(1), 256)

// mask truncates a value to 256 bits, the way every EVM operation does.
func mask(v *big.Int) *big.Int {
	v.Mod(v, Word)
	if v.Sign() < 0 {
		v.Add(v, Word)
	}
	return v
}

func wordFromUint64(v uint64) *big.Int { return new(big.Int).SetUint64(v) }

var (
	ErrOutOfGas          = errors.New("out of gas")
	ErrInvalidJump       = errors.New("jump to a position that is not a JUMPDEST")
	ErrInvalidOpcode     = errors.New("invalid opcode")
	ErrUnsupportedOpcode = errors.New("opcode not implemented")
	ErrReverted          = errors.New("execution reverted")
)

// Config is one message call: the code to run, the input it sees, and who is
// calling.
type Config struct {
	Code     []byte
	Calldata []byte
	Gas      uint64
	Address  *big.Int
	Caller   *big.Int
	Origin   *big.Int
	Value    *big.Int
	// Storage is the contract's storage at the start of the call. The
	// interpreter mutates its own copy, so the caller's map is never touched.
	Storage map[[32]byte]*big.Int
}

// Result is what a call produced.
type Result struct {
	Return   []byte
	Storage  map[[32]byte]*big.Int
	GasUsed  uint64
	GasLeft  uint64
	Steps    int
	Reverted bool
	Err      error
}

func keyFromWord(v *big.Int) [32]byte {
	var key [32]byte
	v.FillBytes(key[:])
	return key
}

// Execute runs the code and never panics on bad input: every fault comes back
// as an error in the Result.
func Execute(cfg Config) (res Result) {
	res.Storage = make(map[[32]byte]*big.Int, len(cfg.Storage))
	for key, value := range cfg.Storage {
		res.Storage[key] = new(big.Int).Set(value)
	}
	if cfg.Value == nil {
		cfg.Value = new(big.Int)
	}
	if cfg.Address == nil {
		cfg.Address = new(big.Int)
	}
	if cfg.Caller == nil {
		cfg.Caller = new(big.Int)
	}
	if cfg.Origin == nil {
		cfg.Origin = cfg.Caller
	}

	stack := NewStack()
	mem := NewMemory()
	gas := cfg.Gas
	jumpdests := validJumpdests(cfg.Code)
	pc := 0

	fail := func(err error) Result {
		res.Err = err
		res.GasUsed = cfg.Gas
		res.GasLeft = 0
		return res
	}
	// The EVM keeps the return data of a revert, so a revert is not a plain
	// failure: it carries data and the unused gas back.
	succeed := func(ret []byte) Result {
		res.Return = ret
		res.GasUsed = cfg.Gas - gas
		res.GasLeft = gas
		return res
	}

	charge := func(amount uint64) bool {
		if amount > gas {
			gas = 0
			return false
		}
		gas -= amount
		return true
	}
	pop := func() (*big.Int, error) { return stack.Pop() }
	push := func(v *big.Int) error { return stack.Push(mask(v)) }

	for pc < len(cfg.Code) {
		op := cfg.Code[pc]
		res.Steps++
		pc++

		switch {
		case op == 0x00: // STOP
			return succeed(nil)

		case op >= 0x60 && op <= 0x7f: // PUSH1..PUSH32
			n := int(op) - 0x5f
			if !charge(GasVeryLow) {
				return fail(ErrOutOfGas)
			}
			value := make([]byte, n)
			available := len(cfg.Code) - pc
			if available < n {
				// Pushing past the end of code pads with zeros, as the EVM does.
				copy(value, cfg.Code[pc:])
				pc = len(cfg.Code)
			} else {
				copy(value, cfg.Code[pc:pc+n])
				pc += n
			}
			if err := push(new(big.Int).SetBytes(value)); err != nil {
				return fail(err)
			}

		case op == 0x5f: // PUSH0
			if !charge(GasBase) {
				return fail(ErrOutOfGas)
			}
			if err := push(new(big.Int)); err != nil {
				return fail(err)
			}

		case op >= 0x80 && op <= 0x8f: // DUP1..DUP16
			if !charge(GasVeryLow) {
				return fail(ErrOutOfGas)
			}
			depth := int(op) - 0x7f
			value, err := stack.Peek(depth - 1)
			if err != nil {
				return fail(err)
			}
			if err := push(new(big.Int).Set(value)); err != nil {
				return fail(err)
			}

		case op >= 0x90 && op <= 0x9f: // SWAP1..SWAP16
			if !charge(GasVeryLow) {
				return fail(ErrOutOfGas)
			}
			if err := stack.Swap(int(op) - 0x8f); err != nil {
				return fail(err)
			}

		case op == 0x50: // POP
			if !charge(GasBase) {
				return fail(ErrOutOfGas)
			}
			if _, err := pop(); err != nil {
				return fail(err)
			}

		case op == 0x01 || op == 0x02 || op == 0x03 || op == 0x04 || op == 0x06: // ADD MUL SUB DIV MOD
			if !charge(GasVeryLow) {
				return fail(ErrOutOfGas)
			}
			a, err1 := pop()
			b, err2 := pop()
			if err1 != nil {
				return fail(err1)
			}
			if err2 != nil {
				return fail(err2)
			}
			out := new(big.Int)
			switch op {
			case 0x01:
				out.Add(a, b)
			case 0x02:
				out.Mul(a, b)
			case 0x03:
				// Every binary op takes the top of the stack as its left operand,
				// which is why a compiler pushes the right-hand one first.
				out.Sub(a, b)
			case 0x04:
				if b.Sign() == 0 {
					out.SetInt64(0)
				} else {
					out.Div(a, b)
				}
			case 0x06:
				if b.Sign() == 0 {
					out.SetInt64(0)
				} else {
					out.Mod(a, b)
				}
			}
			if err := push(out); err != nil {
				return fail(err)
			}

		case op == 0x0a: // EXP
			a, err1 := pop()
			b, err2 := pop()
			if err1 != nil {
				return fail(err1)
			}
			if err2 != nil {
				return fail(err2)
			}
			// EXP is charged per byte of the exponent, which is the mainnet rule.
			bytesOfExp := uint64((b.BitLen() + 7) / 8)
			if !charge(GasExp + GasExpByte*bytesOfExp) {
				return fail(ErrOutOfGas)
			}
			if err := push(new(big.Int).Exp(a, b, Word)); err != nil {
				return fail(err)
			}

		case op == 0x10 || op == 0x11 || op == 0x12 || op == 0x13 || op == 0x14: // LT GT SLT SGT EQ
			if !charge(GasVeryLow) {
				return fail(ErrOutOfGas)
			}
			a, err1 := pop()
			b, err2 := pop()
			if err1 != nil {
				return fail(err1)
			}
			if err2 != nil {
				return fail(err2)
			}
			var truth bool
			switch op {
			case 0x10:
				truth = a.Cmp(b) < 0
			case 0x11:
				truth = a.Cmp(b) > 0
			case 0x12:
				truth = toSigned(a).Cmp(toSigned(b)) < 0
			case 0x13:
				truth = toSigned(a).Cmp(toSigned(b)) > 0
			case 0x14:
				truth = a.Cmp(b) == 0
			}
			out := new(big.Int)
			if truth {
				out.SetInt64(1)
			}
			if err := push(out); err != nil {
				return fail(err)
			}

		case op == 0x15: // ISZERO
			if !charge(GasVeryLow) {
				return fail(ErrOutOfGas)
			}
			a, err := pop()
			if err != nil {
				return fail(err)
			}
			out := new(big.Int)
			if a.Sign() == 0 {
				out.SetInt64(1)
			}
			if err := push(out); err != nil {
				return fail(err)
			}

		case op == 0x16 || op == 0x17 || op == 0x18: // AND OR XOR
			if !charge(GasVeryLow) {
				return fail(ErrOutOfGas)
			}
			a, err1 := pop()
			b, err2 := pop()
			if err1 != nil {
				return fail(err1)
			}
			if err2 != nil {
				return fail(err2)
			}
			out := new(big.Int)
			switch op {
			case 0x16:
				out.And(a, b)
			case 0x17:
				out.Or(a, b)
			case 0x18:
				out.Xor(a, b)
			}
			if err := push(out); err != nil {
				return fail(err)
			}

		case op == 0x19: // NOT
			if !charge(GasVeryLow) {
				return fail(ErrOutOfGas)
			}
			a, err := pop()
			if err != nil {
				return fail(err)
			}
			if err := push(new(big.Int).Sub(Word, big.NewInt(1)).Sub(new(big.Int).Sub(Word, big.NewInt(1)), a)); err != nil {
				return fail(err)
			}

		case op == 0x1b || op == 0x1c || op == 0x1d: // SHL SHR SAR
			if !charge(GasVeryLow) {
				return fail(ErrOutOfGas)
			}
			shift, err1 := pop()
			value, err2 := pop()
			if err1 != nil {
				return fail(err1)
			}
			if err2 != nil {
				return fail(err2)
			}
			out := new(big.Int)
			if shift.Cmp(big.NewInt(256)) >= 0 {
				if op == 0x1d && toSigned(value).Sign() < 0 {
					out.Set(Word)
					out.Sub(out, big.NewInt(1))
				}
			} else {
				n := uint(shift.Uint64())
				switch op {
				case 0x1b:
					out.Lsh(value, n)
				case 0x1c:
					out.Rsh(value, n)
				case 0x1d:
					signed := toSigned(value)
					out.Rsh(signed, n)
					if signed.Sign() < 0 {
						// Rsh on a negative big.Int is arithmetic, which is what
						// SAR wants, and mask() brings it back into the word.
						out = mask(out)
					}
				}
			}
			if err := push(out); err != nil {
				return fail(err)
			}

		case op == 0x20: // SHA3 (Keccak-256 over a memory range)
			offset, err1 := pop()
			size, err2 := pop()
			if err1 != nil {
				return fail(err1)
			}
			if err2 != nil {
				return fail(err2)
			}
			off, n := asOffset(offset), asOffset(size)
			if !charge(GasKeccak + GasKeccakWord*((n+31)/32) + memoryCost(uint64(mem.Size()), off, n)) {
				return fail(ErrOutOfGas)
			}
			hash := Keccak256(mem.Read(off, n))
			if err := push(new(big.Int).SetBytes(hash)); err != nil {
				return fail(err)
			}

		case op == 0x51: // MLOAD
			offset, err := pop()
			if err != nil {
				return fail(err)
			}
			off := asOffset(offset)
			if !charge(GasVeryLow + memoryCost(uint64(mem.Size()), off, 32)) {
				return fail(ErrOutOfGas)
			}
			if err := push(mem.wordAt(off)); err != nil {
				return fail(err)
			}

		case op == 0x52: // MSTORE
			offset, err1 := pop()
			value, err2 := pop()
			if err1 != nil {
				return fail(err1)
			}
			if err2 != nil {
				return fail(err2)
			}
			off := asOffset(offset)
			if !charge(GasVeryLow + memoryCost(uint64(mem.Size()), off, 32)) {
				return fail(ErrOutOfGas)
			}
			var buf [32]byte
			value.FillBytes(buf[:])
			mem.Write(off, buf[:])

		case op == 0x53: // MSTORE8
			offset, err1 := pop()
			value, err2 := pop()
			if err1 != nil {
				return fail(err1)
			}
			if err2 != nil {
				return fail(err2)
			}
			off := asOffset(offset)
			if !charge(GasVeryLow + memoryCost(uint64(mem.Size()), off, 1)) {
				return fail(ErrOutOfGas)
			}
			mem.StoreByte(off, byte(value.Uint64()&0xff))

		case op == 0x54: // SLOAD
			key, err := pop()
			if err != nil {
				return fail(err)
			}
			if !charge(GasSload) {
				return fail(ErrOutOfGas)
			}
			value, ok := res.Storage[keyFromWord(key)]
			if !ok {
				value = new(big.Int)
			}
			if err := push(new(big.Int).Set(value)); err != nil {
				return fail(err)
			}

		case op == 0x55: // SSTORE
			key, err1 := pop()
			value, err2 := pop()
			if err1 != nil {
				return fail(err1)
			}
			if err2 != nil {
				return fail(err2)
			}
			slot := keyFromWord(key)
			current, ok := res.Storage[slot]
			cost := uint64(GasSstoreKeep)
			if !ok || current.Sign() == 0 {
				if value.Sign() != 0 {
					cost = GasSstoreSet
				}
			}
			if !charge(cost) {
				return fail(ErrOutOfGas)
			}
			if value.Sign() == 0 {
				delete(res.Storage, slot)
			} else {
				res.Storage[slot] = new(big.Int).Set(value)
			}

		case op == 0x56: // JUMP
			dest, err := pop()
			if err != nil {
				return fail(err)
			}
			if !charge(GasMid) {
				return fail(ErrOutOfGas)
			}
			target, ok := jumpTarget(dest, jumpdests, len(cfg.Code))
			if !ok {
				return fail(ErrInvalidJump)
			}
			pc = target

		case op == 0x57: // JUMPI
			dest, err1 := pop()
			cond, err2 := pop()
			if err1 != nil {
				return fail(err1)
			}
			if err2 != nil {
				return fail(err2)
			}
			if !charge(GasHigh) {
				return fail(ErrOutOfGas)
			}
			if cond.Sign() != 0 {
				target, ok := jumpTarget(dest, jumpdests, len(cfg.Code))
				if !ok {
					return fail(ErrInvalidJump)
				}
				pc = target
			}

		case op == 0x58: // PC
			if !charge(GasBase) {
				return fail(ErrOutOfGas)
			}
			if err := push(wordFromUint64(uint64(pc - 1))); err != nil {
				return fail(err)
			}

		case op == 0x59: // MSIZE
			if !charge(GasBase) {
				return fail(ErrOutOfGas)
			}
			if err := push(wordFromUint64(uint64(mem.Size()))); err != nil {
				return fail(err)
			}

		case op == 0x5a: // GAS
			if !charge(GasBase) {
				return fail(ErrOutOfGas)
			}
			if err := push(wordFromUint64(gas)); err != nil {
				return fail(err)
			}

		case op == 0x5b: // JUMPDEST
			if !charge(GasJumpdest) {
				return fail(ErrOutOfGas)
			}

		case op == 0x35: // CALLDATALOAD
			offset, err := pop()
			if err != nil {
				return fail(err)
			}
			if !charge(GasVeryLow) {
				return fail(ErrOutOfGas)
			}
			if err := push(new(big.Int).SetBytes(readPadded(cfg.Calldata, asOffset(offset), 32))); err != nil {
				return fail(err)
			}

		case op == 0x36: // CALLDATASIZE
			if !charge(GasBase) {
				return fail(ErrOutOfGas)
			}
			if err := push(wordFromUint64(uint64(len(cfg.Calldata)))); err != nil {
				return fail(err)
			}

		case op == 0x37: // CALLDATACOPY
			destOffset, err1 := pop()
			srcOffset, err2 := pop()
			size, err3 := pop()
			if err1 != nil {
				return fail(err1)
			}
			if err2 != nil {
				return fail(err2)
			}
			if err3 != nil {
				return fail(err3)
			}
			dest, src, n := asOffset(destOffset), asOffset(srcOffset), asOffset(size)
			if !charge(GasVeryLow+GasCopyWord*((n+31)/32)+memoryCost(uint64(mem.Size()), dest, n)) {
				return fail(ErrOutOfGas)
			}
			mem.Write(dest, readPadded(cfg.Calldata, src, n))

		case op == 0x38: // CODESIZE
			if !charge(GasBase) {
				return fail(ErrOutOfGas)
			}
			if err := push(wordFromUint64(uint64(len(cfg.Code)))); err != nil {
				return fail(err)
			}

		case op == 0x39: // CODECOPY
			destOffset, err1 := pop()
			srcOffset, err2 := pop()
			size, err3 := pop()
			if err1 != nil {
				return fail(err1)
			}
			if err2 != nil {
				return fail(err2)
			}
			if err3 != nil {
				return fail(err3)
			}
			dest, src, n := asOffset(destOffset), asOffset(srcOffset), asOffset(size)
			if !charge(GasVeryLow+GasCopyWord*((n+31)/32)+memoryCost(uint64(mem.Size()), dest, n)) {
				return fail(ErrOutOfGas)
			}
			mem.Write(dest, readPadded(cfg.Code, src, n))

		case op == 0x30: // ADDRESS
			if !charge(GasBase) {
				return fail(ErrOutOfGas)
			}
			if err := push(cfg.Address); err != nil {
				return fail(err)
			}

		case op == 0x33: // CALLER
			if !charge(GasBase) {
				return fail(ErrOutOfGas)
			}
			if err := push(cfg.Caller); err != nil {
				return fail(err)
			}

		case op == 0x32: // ORIGIN
			if !charge(GasBase) {
				return fail(ErrOutOfGas)
			}
			if err := push(cfg.Origin); err != nil {
				return fail(err)
			}

		case op == 0x34: // CALLVALUE
			if !charge(GasBase) {
				return fail(ErrOutOfGas)
			}
			if err := push(cfg.Value); err != nil {
				return fail(err)
			}

		case op == 0xf3: // RETURN
			offset, err1 := pop()
			size, err2 := pop()
			if err1 != nil {
				return fail(err1)
			}
			if err2 != nil {
				return fail(err2)
			}
			off, n := asOffset(offset), asOffset(size)
			if !charge(memoryCost(uint64(mem.Size()), off, n)) {
				return fail(ErrOutOfGas)
			}
			return succeed(mem.Read(off, n))

		case op == 0xfd: // REVERT
			offset, err1 := pop()
			size, err2 := pop()
			if err1 != nil {
				return fail(err1)
			}
			if err2 != nil {
				return fail(err2)
			}
			off, n := asOffset(offset), asOffset(size)
			if !charge(memoryCost(uint64(mem.Size()), off, n)) {
				return fail(ErrOutOfGas)
			}
			out := succeed(mem.Read(off, n))
			out.Reverted = true
			out.Err = ErrReverted
			return out

		case op == 0xfe: // INVALID
			return fail(ErrInvalidOpcode)

		default:
			return fail(fmt.Errorf("%w: 0x%02x at pc %d", ErrUnsupportedOpcode, op, pc-1))
		}
	}
	// Running off the end of code is a STOP.
	return succeed(nil)
}

// asOffset reads an offset or length word. Values that do not fit in 64 bits
// cannot be addressed, and the real EVM runs out of gas on them long before
// anything is allocated; here they saturate, which the gas charge then rejects.
func asOffset(v *big.Int) uint64 {
	if !v.IsUint64() {
		return ^uint64(0)
	}
	return v.Uint64()
}

func toSigned(v *big.Int) *big.Int {
	if v.Bit(255) == 1 {
		out := new(big.Int).Sub(v, Word)
		return out
	}
	return new(big.Int).Set(v)
}

// readPadded copies size bytes at offset out of data, zero-filling past the end.
func readPadded(data []byte, offset, size uint64) []byte {
	out := make([]byte, size)
	if size == 0 || offset >= uint64(len(data)) {
		return out
	}
	copy(out, data[offset:])
	return out
}

// validJumpdests marks every JUMPDEST that is an instruction rather than an
// operand: a 0x5b inside PUSH data is not a valid target.
func validJumpdests(code []byte) []bool {
	valid := make([]bool, len(code))
	for pc := 0; pc < len(code); pc++ {
		op := code[pc]
		if op == 0x5b {
			valid[pc] = true
			continue
		}
		if op >= 0x60 && op <= 0x7f {
			pc += int(op) - 0x5f
		}
	}
	return valid
}

func jumpTarget(dest *big.Int, valid []bool, codeLen int) (int, bool) {
	if !dest.IsUint64() {
		return 0, false
	}
	target := int(dest.Uint64())
	if target < 0 || target >= codeLen || !valid[target] {
		return 0, false
	}
	return target, true
}
