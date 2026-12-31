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
	// When World is set, storage comes from the account at Address instead and
	// this field is ignored.
	Storage map[[32]byte]*big.Int
	// World is the state the call can read and call into. It is copied on the
	// way in and the post-state comes back in Result.World, so the caller's
	// World is never mutated.
	World *World
	// Access is the EIP-2929 set of addresses and slots this execution has
	// touched. Every frame shares one, so a slot warmed by an inner call stays
	// warm in its caller. A nil set means the frame creates one and warms the
	// sender, the target and the precompiles, which is what a top-level
	// execution needs.
	Access *AccessSet
	// AccessList is the EIP-2930 list a transaction can carry: addresses and
	// storage slots the transaction says it will touch, warmed before it runs.
	// It only means something when Access is nil, which is the top-level case.
	AccessList []AccessTuple
	// Static forbids state changes, which is what STATICCALL sets for its
	// callee.
	Static bool
	// Block is the context the environment opcodes read. A zero Block gives
	// zeroes, which is what a test that does not care about time wants.
	Block Block
	// GasPrice is what the transaction pays per unit of gas, for GASPRICE. It
	// is transaction context rather than block context, so it sits here.
	GasPrice *big.Int
}

// Block is the chain context a call can see. It is a value, not a chain: there
// is no header to validate and no block hash to look up, so BLOCKHASH stays
// unimplemented rather than returning a hash of nothing.
type Block struct {
	Number uint64
	// Hashes is the block hash BLOCKHASH can answer with, keyed by block
	// number. An interpreter has no chain, so this is the caller's chain: the
	// opcode returns the hash for a number in the last 256 blocks and zero for
	// anything else, which is exactly what mainnet does with an out-of-range
	// number. Leaving it nil makes BLOCKHASH return zero, which is honest about
	// having no chain to ask.
	Hashes     map[uint64][32]byte
	Timestamp  uint64
	GasLimit   uint64
	Coinbase   Address
	Difficulty *big.Int
	ChainID    *big.Int
	BaseFee    *big.Int
}

// Log is one LOG entry: the emitting account, the topics and the data.
type Log struct {
	Address Address
	Topics  []*big.Int
	Data    []byte
}

// Result is what a call produced.
type Result struct {
	Return   []byte
	Storage  map[[32]byte]*big.Int
	World    *World
	GasUsed  uint64
	GasLeft  uint64
	Steps    int
	Depth    int
	Logs     []Log
	Reverted bool
	Err      error
	// Access is the EIP-2929 set this execution used, so a caller can see what
	// stayed warm and a test can check it.
	Access *AccessSet
	// GasRefund is what EIP-3529 lets the transaction take back: the refund
	// counter, capped at a fifth of the gas used.
	GasRefund uint64
}

func keyFromWord(v *big.Int) [32]byte {
	var key [32]byte
	v.FillBytes(key[:])
	return key
}

// Execute runs one message call at depth zero and never panics on bad input:
// every fault comes back as an error in the Result.
func Execute(cfg Config) Result {
	// A call with no World runs against Config.Storage alone, so the world stays
	// nil: cloning it would produce an empty one and silently ignore the
	// storage the caller supplied.
	var world *World
	if cfg.World != nil {
		world = cfg.World.Clone()
	}
	res := runFrame(cfg, world, 0)
	res.World = world
	// EIP-3529: a transaction may take back at most a fifth of what it spent,
	// whatever the counter says.
	if res.Err == nil && res.Access != nil {
		refund := res.Access.RefundNow()
		if refund > 0 {
			capped := uint64(refund)
			if limit := res.GasUsed / GasRefundQuotient; capped > limit {
				capped = limit
			}
			res.GasRefund = capped
		}
	}
	return res
}

// runFrame is one call's worth of stack, memory and gas.
func runFrame(cfg Config, world *World, depth int) (res Result) {
	res.Depth = depth
	var address Address
	if cfg.Address != nil {
		address = AddressFromWord(cfg.Address)
	}
	// The frame writes straight into the account's storage map, so a nested
	// DELEGATECALL and its caller share one set of slots the way the EVM does.
	// A snapshot is what makes a revert local: restoring it undoes this frame's
	// writes and leaves an outer frame's alone.
	access := cfg.Access
	if access == nil {
		access = NewAccessSet()
		// EIP-2929: the sender, the call target and every precompile start
		// warm, so the first access to them is charged the warm price.
		for number := 1; number <= 10; number++ {
			var precompile Address
			precompile[19] = byte(number)
			access.WarmAddress(precompile)
		}
		access.WarmAddress(address)
		// EIP-2930: the access list a transaction carries is warm before the
		// first opcode runs, which is what makes it worth paying for.
		for _, tuple := range cfg.AccessList {
			access.WarmAddress(tuple.Address)
			for _, slot := range tuple.StorageKeys {
				access.TouchSlot(tuple.Address, slot)
			}
		}
		if cfg.Origin != nil {
			access.WarmAddress(AddressFromWord(cfg.Origin))
		}
		if cfg.Caller != nil {
			access.WarmAddress(AddressFromWord(cfg.Caller))
		}
	}
	res.Access = access
	store := map[[32]byte]*big.Int{}
	if world != nil {
		store = world.account(address).Storage
	} else {
		for key, value := range cfg.Storage {
			store[key] = new(big.Int).Set(value)
		}
	}
	snapshot := make(map[[32]byte]*big.Int, len(store))
	for key, value := range store {
		snapshot[key] = new(big.Int).Set(value)
	}
	refundAtEntry := access.RefundNow()
	rollback := func() {
		for key := range store {
			delete(store, key)
		}
		for key, value := range snapshot {
			store[key] = value
		}
		// A reverted frame takes its refunds back with it, which is why the
		// counter lives on the shared set rather than in the frame.
		access.SetRefund(refundAtEntry)
	}
	publish := func() {
		res.Storage = make(map[[32]byte]*big.Int, len(store))
		for key, value := range store {
			res.Storage[key] = new(big.Int).Set(value)
		}
	}
	returnData := []byte{}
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
		rollback()
		publish()
		return res
	}
	// The EVM keeps the return data of a revert, so a revert is not a plain
	// failure: it carries data and the unused gas back.
	succeed := func(ret []byte) Result {
		res.Return = ret
		res.GasUsed = cfg.Gas - gas
		res.GasLeft = gas
		publish()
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

		case op == 0x01 || op == 0x02 || op == 0x03 || op == 0x04 || op == 0x05 || op == 0x06 || op == 0x07: // ADD MUL SUB DIV SDIV MOD SMOD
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
			case 0x05:
				// SDIV and SMOD read both operands as two's complement and
				// truncate toward zero, which is not what big.Int's Div does.
				if b.Sign() == 0 {
					out.SetInt64(0)
				} else {
					out.Quo(toSigned(a), toSigned(b))
				}
			case 0x06:
				if b.Sign() == 0 {
					out.SetInt64(0)
				} else {
					out.Mod(a, b)
				}
			case 0x07:
				if b.Sign() == 0 {
					out.SetInt64(0)
				} else {
					out.Rem(toSigned(a), toSigned(b))
				}
			}
			if err := push(out); err != nil {
				return fail(err)
			}

		case op == 0x08 || op == 0x09: // ADDMOD MULMOD
			if !charge(GasMid) {
				return fail(ErrOutOfGas)
			}
			a, err1 := pop()
			b, err2 := pop()
			modulus, err3 := pop()
			for _, e := range []error{err1, err2, err3} {
				if e != nil {
					return fail(e)
				}
			}
			out := new(big.Int)
			if modulus.Sign() != 0 {
				// The sum or product is taken at full precision and reduced
				// afterwards, which is the point of these two: no 256-bit wrap.
				if op == 0x08 {
					out.Add(a, b)
				} else {
					out.Mul(a, b)
				}
				out.Mod(out, modulus)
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

		case op == 0x0b: // SIGNEXTEND
			if !charge(GasLow) {
				return fail(ErrOutOfGas)
			}
			byteIndex, err1 := pop()
			value, err2 := pop()
			for _, e := range []error{err1, err2} {
				if e != nil {
					return fail(e)
				}
			}
			out := new(big.Int).Set(value)
			if byteIndex.IsUint64() && byteIndex.Uint64() < 31 {
				bit := uint(8*byteIndex.Uint64() + 7)
				mask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), bit+1), big.NewInt(1))
				if value.Bit(int(bit)) == 1 {
					// Sign-extend: set every bit above the sign bit.
					out.Set(new(big.Int).Sub(Word, big.NewInt(1)))
					out.Xor(out, mask)
					out.Or(out, value)
				} else {
					out.And(value, mask)
				}
			}
			if err := push(out); err != nil {
				return fail(err)
			}

		case op == 0x1a: // BYTE
			if !charge(GasVeryLow) {
				return fail(ErrOutOfGas)
			}
			index, err1 := pop()
			value, err2 := pop()
			for _, e := range []error{err1, err2} {
				if e != nil {
					return fail(e)
				}
			}
			out := new(big.Int)
			if index.IsUint64() && index.Uint64() < 32 {
				// BYTE counts from the most significant end of the word.
				shift := uint(8 * (31 - index.Uint64()))
				out.Rsh(value, shift)
				out.And(out, big.NewInt(0xff))
			}
			if err := push(out); err != nil {
				return fail(err)
			}

		case op == 0x3a: // GASPRICE
			if !charge(GasBase) {
				return fail(ErrOutOfGas)
			}
			price := new(big.Int)
			if cfg.GasPrice != nil {
				price.Set(cfg.GasPrice)
			}
			if err := push(price); err != nil {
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

		case op == 0xf1 || op == 0xf2 || op == 0xf4 || op == 0xfa: // CALL CALLCODE DELEGATECALL STATICCALL
			// Stack order, top first: gas, address, value (CALL only), args
			// offset, args size, return offset, return size.
			gasLimitWord, err := pop()
			if err != nil {
				return fail(err)
			}
			toWord, err := pop()
			if err != nil {
				return fail(err)
			}
			var callValue *big.Int
			if op == 0xf1 || op == 0xf2 {
				callValue, err = pop()
				if err != nil {
					return fail(err)
				}
			} else {
				callValue = new(big.Int)
			}
			argsOffsetWord, err1 := pop()
			argsSizeWord, err2 := pop()
			retOffsetWord, err3 := pop()
			retSizeWord, err4 := pop()
			for _, e := range []error{err1, err2, err3, err4} {
				if e != nil {
					return fail(e)
				}
			}
			argsOffset, argsSize := asOffset(argsOffsetWord), asOffset(argsSizeWord)
			retOffset, retSize := asOffset(retOffsetWord), asOffset(retSizeWord)
			if cfg.Static && callValue.Sign() != 0 {
				return fail(errors.New("value transfer in a static call"))
			}
			// EIP-2929 replaced the flat 700 for the call opcodes with the
			// cold/warm account access price.
			to := AddressFromWord(toWord)
			base := accessCost(access, to) + memoryCost(uint64(mem.Size()), argsOffset, argsSize)
			if callValue.Sign() != 0 {
				base += GasCallValue
			}
			if !charge(base) {
				return fail(ErrOutOfGas)
			}
			args := mem.Read(argsOffset, argsSize)

			// EIP-150: the callee gets at most all but a 64th of what is left.
			forwarded := gas - gas/64
			if gasLimitWord.IsUint64() && gasLimitWord.Uint64() < forwarded {
				forwarded = gasLimitWord.Uint64()
			}
			stipend := uint64(0)
			if callValue.Sign() != 0 {
				stipend = GasCallStipend
			}
			if forwarded+stipend > gas {
				stipend = gas - forwarded
			}
			gas -= forwarded + stipend

			if depth+1 > 1024 {
				// Depth limit: the call fails, the gas comes back.
				gas += forwarded + stipend
				returnData = nil
				if err := push(new(big.Int)); err != nil {
					return fail(err)
				}
				continue
			}

			// A precompile is code that lives outside the interpreter: run it
			// here instead of opening a frame.
			if number := PrecompileAddress(to); number != 0 {
				out, preErr := runPrecompile(number, args, forwarded+stipend)
				returnData = out
				if preErr != nil {
					// The call fails; whatever gas it was given is gone.
					if err := push(new(big.Int)); err != nil {
						return fail(err)
					}
					continue
				}
				gas += forwarded + stipend - precompileGas(number, args)
				if retSize > 0 && len(out) > 0 {
					chunk := make([]byte, retSize)
					copy(chunk, out)
					mem.Write(retOffset, chunk)
				}
				if err := push(big.NewInt(1)); err != nil {
					return fail(err)
				}
				continue
			}

			child := Config{
				Calldata: args,
				Gas:      forwarded + stipend,
				Static:   cfg.Static || op == 0xfa,
				Access:   access,
				World:    world,
			}
			switch op {
			case 0xf1: // CALL
				child.Address = to.Word()
				child.Caller = cfg.Address
				child.Value = callValue
				if world.Account(address) != nil && callValue.Sign() != 0 {
					from := world.account(address)
					if from.Balance.Cmp(callValue) < 0 {
						// Not enough balance: the call fails without running code.
						gas += forwarded + stipend
						returnData = nil
						if err := push(new(big.Int)); err != nil {
							return fail(err)
						}
						continue
					}
					from.Balance.Sub(from.Balance, callValue)
					world.account(to).Balance.Add(world.account(to).Balance, callValue)
				}
				child.Code = nil
				if account := world.Account(to); account != nil {
					child.Code = account.Code
				}
			case 0xf2: // CALLCODE: the callee's code against this frame's storage
				child.Address = cfg.Address
				child.Caller = cfg.Address
				child.Value = callValue
				if account := world.Account(to); account != nil {
					child.Code = account.Code
				}
			case 0xf4: // DELEGATECALL: the callee's code, this frame's identity
				child.Address = cfg.Address
				child.Caller = cfg.Caller
				child.Value = cfg.Value
				if account := world.Account(to); account != nil {
					child.Code = account.Code
				}
			case 0xfa: // STATICCALL
				child.Address = to.Word()
				child.Caller = cfg.Address
				child.Value = new(big.Int)
				if account := world.Account(to); account != nil {
					child.Code = account.Code
				}
			}

			result := runFrame(child, world, depth+1)
			returnData = result.Return
			// A callee's logs belong to the transaction, so they are kept even
			// when the call itself fails: only a revert in the outermost frame
			// discards them, and that is the caller's problem, not this one's.
			res.Logs = append(res.Logs, result.Logs...)
			if result.Err != nil && !result.Reverted {
				// A fault in the callee consumes everything it was given.
				res.Steps += result.Steps
			} else {
				gas += result.GasLeft
				res.Steps += result.Steps
			}
			if retSize > 0 && len(returnData) > 0 {
				chunk := make([]byte, retSize)
				copy(chunk, returnData)
				mem.Write(retOffset, chunk)
			}
			outcome := new(big.Int)
			if result.Err == nil {
				outcome.SetInt64(1)
			}
			if err := push(outcome); err != nil {
				return fail(err)
			}

		case op == 0x3d: // RETURNDATASIZE
			if !charge(GasBase) {
				return fail(ErrOutOfGas)
			}
			if err := push(wordFromUint64(uint64(len(returnData)))); err != nil {
				return fail(err)
			}

		case op == 0x3e: // RETURNDATACOPY
			destWord, err1 := pop()
			srcWord, err2 := pop()
			sizeWord, err3 := pop()
			for _, e := range []error{err1, err2, err3} {
				if e != nil {
					return fail(e)
				}
			}
			dest, src, n := asOffset(destWord), asOffset(srcWord), asOffset(sizeWord)
			if src+n < src || src+n > uint64(len(returnData)) {
				return fail(errors.New("RETURNDATACOPY past the end of the return data"))
			}
			if !charge(GasVeryLow + GasCopyWord*((n+31)/32) + memoryCost(uint64(mem.Size()), dest, n)) {
				return fail(ErrOutOfGas)
			}
			chunk := make([]byte, n)
			copy(chunk, returnData[src:])
			mem.Write(dest, chunk)

		case op == 0x31: // BALANCE
			addrWord, err := pop()
			if err != nil {
				return fail(err)
			}
			if !charge(accessCost(access, AddressFromWord(addrWord))) {
				return fail(ErrOutOfGas)
			}
			balance := new(big.Int)
			if account := world.Account(AddressFromWord(addrWord)); account != nil && account.Balance != nil {
				balance.Set(account.Balance)
			}
			if err := push(balance); err != nil {
				return fail(err)
			}

		case op == 0x47: // SELFBALANCE
			if !charge(GasLow) {
				return fail(ErrOutOfGas)
			}
			balance := new(big.Int)
			if account := world.Account(address); account != nil && account.Balance != nil {
				balance.Set(account.Balance)
			}
			if err := push(balance); err != nil {
				return fail(err)
			}

		case op == 0xf0 || op == 0xf5: // CREATE CREATE2
			if cfg.Static {
				return fail(errors.New("CREATE in a static call"))
			}
			value, err1 := pop()
			offsetWord, err2 := pop()
			sizeWord, err3 := pop()
			for _, e := range []error{err1, err2, err3} {
				if e != nil {
					return fail(e)
				}
			}
			var salt *big.Int
			if op == 0xf5 {
				saltWord, err := pop()
				if err != nil {
					return fail(err)
				}
				salt = saltWord
			}
			off, size := asOffset(offsetWord), asOffset(sizeWord)
			base := uint64(GasCreate) + GasCreateWord*((size+31)/32) + memoryCost(uint64(mem.Size()), off, size)
			if op == 0xf5 {
				base += GasKeccakWord * ((size + 31) / 32)
			}
			if !charge(base) {
				return fail(ErrOutOfGas)
			}
			// EIP-3860: init code is capped at 49152 bytes, twice the runtime
			// code limit, and charged two gas a word for being hashed.
			if size > MaxInitCodeSize {
				return fail(ErrOutOfGas)
			}
			if !charge(2 * ((size + 31) / 32)) {
				return fail(ErrOutOfGas)
			}
			initCode := mem.Read(off, size)

			// The address comes from the creator's nonce, or from the salt and
			// the init code for CREATE2, which is why CREATE2 can be predicted.
			var newAddress Address
			if op == 0xf0 {
				newAddress = CreateAddress(address, world.NextNonce(address))
			} else {
				newAddress = Create2Address(address, salt, initCode)
			}
			// EIP-2929: the address a create touches is warm from here on.
			access.WarmAddress(newAddress)
			if existing := world.Account(newAddress); existing != nil && len(existing.Code) > 0 {
				// A collision is a failure, not an overwrite.
				returnData = nil
				if err := push(new(big.Int)); err != nil {
					return fail(err)
				}
				continue
			}

			forwarded := gas - gas/64
			gas -= forwarded
			created := runFrame(Config{
				Code:    initCode,
				Gas:     forwarded,
				Address: newAddress.Word(),
				Caller:  cfg.Address,
				Value:   value,
				Static:  cfg.Static,
				Block:   cfg.Block,
				Access:  access,
			}, world, depth+1)
			res.Steps += created.Steps
			returnData = created.Return

			if created.Err != nil {
				// A failed init code consumes everything it was given and the
				// address is not created.
				outcome := new(big.Int)
				if err := push(outcome); err != nil {
					return fail(err)
				}
				continue
			}
			gas += created.GasLeft
			code := created.Return
			// EIP-170 caps a contract's runtime code at 24576 bytes and EIP-3541
			// reserves the 0xEF first byte for EOF, so neither may be deployed.
			// Both fail the create with all of its gas spent, as mainnet does.
			if len(code) > MaxCodeSize {
				gas = 0
				return fail(ErrOutOfGas)
			}
			if len(code) > 0 && code[0] == 0xEF {
				gas = 0
				return fail(ErrOutOfGas)
			}
			deposit := uint64(GasCodeDeposit) * uint64(len(code))
			if deposit > gas {
				// Not enough gas left to store the code: the create fails and the
				// gas is gone, which is the mainnet behaviour.
				gas = 0
				return fail(ErrOutOfGas)
			}
			gas -= deposit
			world.SetCode(newAddress, code)
			if value.Sign() != 0 {
				from := world.account(address)
				if from.Balance.Cmp(value) < 0 {
					outcome := new(big.Int)
					if err := push(outcome); err != nil {
						return fail(err)
					}
					continue
				}
				from.Balance.Sub(from.Balance, value)
				world.account(newAddress).Balance.Add(world.account(newAddress).Balance, value)
			}
			if err := push(newAddress.Word()); err != nil {
				return fail(err)
			}

		case op == 0x3b: // EXTCODESIZE
			addrWord, err := pop()
			if err != nil {
				return fail(err)
			}
			if !charge(accessCost(access, AddressFromWord(addrWord))) {
				return fail(ErrOutOfGas)
			}
			size := 0
			if account := world.Account(AddressFromWord(addrWord)); account != nil {
				size = len(account.Code)
			}
			if err := push(wordFromUint64(uint64(size))); err != nil {
				return fail(err)
			}

		case op == 0x3c: // EXTCODECOPY
			addrWord, err1 := pop()
			destWord, err2 := pop()
			srcWord, err3 := pop()
			sizeWord, err4 := pop()
			for _, e := range []error{err1, err2, err3, err4} {
				if e != nil {
					return fail(e)
				}
			}
			dest, src, n := asOffset(destWord), asOffset(srcWord), asOffset(sizeWord)
			if !charge(accessCost(access, AddressFromWord(addrWord)) + GasCopyWord*((n+31)/32) + memoryCost(uint64(mem.Size()), dest, n)) {
				return fail(ErrOutOfGas)
			}
			var code []byte
			if account := world.Account(AddressFromWord(addrWord)); account != nil {
				code = account.Code
			}
			mem.Write(dest, readPadded(code, src, n))

		case op == 0x3f: // EXTCODEHASH
			addrWord, err := pop()
			if err != nil {
				return fail(err)
			}
			if !charge(accessCost(access, AddressFromWord(addrWord))) {
				return fail(ErrOutOfGas)
			}
			hash := new(big.Int)
			if account := world.Account(AddressFromWord(addrWord)); account != nil {
				hash.SetBytes(Keccak256(account.Code))
			}
			if err := push(hash); err != nil {
				return fail(err)
			}

		case op >= 0xa0 && op <= 0xa4: // LOG0..LOG4
			if cfg.Static {
				return fail(errors.New("LOG in a static call"))
			}
			offsetWord, err1 := pop()
			sizeWord, err2 := pop()
			if err1 != nil {
				return fail(err1)
			}
			if err2 != nil {
				return fail(err2)
			}
			topics := make([]*big.Int, int(op)-0xa0)
			for i := range topics {
				topic, err := pop()
				if err != nil {
					return fail(err)
				}
				topics[i] = new(big.Int).Set(topic)
			}
			off, n := asOffset(offsetWord), asOffset(sizeWord)
			if !charge(GasLog + GasLogTopic*uint64(len(topics)) + GasLogByte*n + memoryCost(uint64(mem.Size()), off, n)) {
				return fail(ErrOutOfGas)
			}
			res.Logs = append(res.Logs, Log{Address: address, Topics: topics, Data: mem.Read(off, n)})

		case op == 0x41 || op == 0x42 || op == 0x43 || op == 0x44 || op == 0x45 || op == 0x46 || op == 0x48:
			// COINBASE TIMESTAMP NUMBER DIFFICULTY GASLIMIT CHAINID BASEFEE
			if !charge(GasBase) {
				return fail(ErrOutOfGas)
			}
			var out *big.Int
			switch op {
			case 0x41:
				out = cfg.Block.Coinbase.Word()
			case 0x42:
				out = wordFromUint64(cfg.Block.Timestamp)
			case 0x43:
				out = wordFromUint64(cfg.Block.Number)
			case 0x44:
				out = new(big.Int)
				if cfg.Block.Difficulty != nil {
					out.Set(cfg.Block.Difficulty)
				}
			case 0x45:
				out = wordFromUint64(cfg.Block.GasLimit)
			case 0x46:
				out = new(big.Int)
				if cfg.Block.ChainID != nil {
					out.Set(cfg.Block.ChainID)
				}
			case 0x48:
				out = new(big.Int)
				if cfg.Block.BaseFee != nil {
					out.Set(cfg.Block.BaseFee)
				}
			}
			if err := push(out); err != nil {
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
			slot := keyFromWord(key)
			if !charge(slotAccessCost(access, address, slot)) {
				return fail(ErrOutOfGas)
			}
			value, ok := store[slot]
			if !ok {
				value = new(big.Int)
			}
			if err := push(new(big.Int).Set(value)); err != nil {
				return fail(err)
			}

		case op == 0x55: // SSTORE
			if cfg.Static {
				return fail(errors.New("SSTORE in a static call"))
			}
			key, err1 := pop()
			value, err2 := pop()
			if err1 != nil {
				return fail(err1)
			}
			if err2 != nil {
				return fail(err2)
			}
			slot := keyFromWord(key)
			cold := access.TouchSlot(address, slot)
			// EIP-2200 prices a write against the value the slot held when the
			// transaction started, so the first touch records it before any
			// write can change it.
			original := access.RecordOriginal(address, slot, store[slot])
			current := store[slot]
			if current == nil {
				current = new(big.Int)
			}
			var cost uint64
			switch {
			case current.Cmp(value) == 0:
				// Writing the value that is already there is a read.
				cost = WarmStorageReadCost
			case original.Cmp(current) == 0:
				// The slot is still as the transaction found it.
				if original.Sign() == 0 {
					cost = GasSstoreSet
				} else {
					cost = GasSstoreKeep
					if value.Sign() == 0 {
						access.AddRefund(GasSstoreClearsSchedule)
					}
				}
			default:
				// A second write in the same transaction: cheap, with the
				// refunds adjusted so the pair settles at what one write costs.
				cost = WarmStorageReadCost
				if original.Sign() != 0 {
					if current.Sign() == 0 {
						access.AddRefund(-GasSstoreClearsSchedule)
					}
					if value.Sign() == 0 {
						access.AddRefund(GasSstoreClearsSchedule)
					}
				}
				if original.Cmp(value) == 0 {
					if original.Sign() == 0 {
						access.AddRefund(int64(GasSstoreSet - WarmStorageReadCost))
					} else {
						access.AddRefund(int64(GasSstoreKeep - WarmStorageReadCost))
					}
				}
			}
			if cold {
				cost += ColdSloadCost
			}
			if !charge(cost) {
				return fail(ErrOutOfGas)
			}
			if value.Sign() == 0 {
				delete(store, slot)
			} else {
				store[slot] = new(big.Int).Set(value)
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
			if !charge(GasVeryLow + GasCopyWord*((n+31)/32) + memoryCost(uint64(mem.Size()), dest, n)) {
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
			if !charge(GasVeryLow + GasCopyWord*((n+31)/32) + memoryCost(uint64(mem.Size()), dest, n)) {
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
			// A revert discards this frame's storage writes and keeps the gas.
			rollback()
			out := succeed(mem.Read(off, n))
			out.Reverted = true
			out.Err = ErrReverted
			return out

		case op == 0xff: // SELFDESTRUCT
			if cfg.Static {
				return fail(errors.New("SELFDESTRUCT in a static call"))
			}
			beneficiaryWord, err := pop()
			if err != nil {
				return fail(err)
			}
			beneficiary := AddressFromWord(beneficiaryWord)
			cost := uint64(GasSstoreKeep)
			if access.TouchAddress(beneficiary) {
				cost += ColdAccountAccessCost
			}
			if !charge(cost) {
				return fail(ErrOutOfGas)
			}
			if account := world.Account(address); account != nil {
				if account.Balance != nil && account.Balance.Sign() > 0 {
					world.account(beneficiary).Balance.Add(world.account(beneficiary).Balance, account.Balance)
				}
				delete(world.Accounts, address)
			}
			// The rest of the code does not run: the account is gone.
			return succeed(nil)

		case op == 0x40: // BLOCKHASH
			number, err := pop()
			if err != nil {
				return fail(err)
			}
			if !charge(GasHigh) {
				return fail(ErrOutOfGas)
			}
			hash := new(big.Int)
			// Only the 256 blocks before the current one have a hash the EVM
			// will answer with; anything else is zero, not an error.
			if number.IsUint64() && cfg.Block.Hashes != nil {
				wanted := number.Uint64()
				current := cfg.Block.Number
				if wanted < current && current-wanted <= 256 {
					if value, ok := cfg.Block.Hashes[wanted]; ok {
						hash.SetBytes(value[:])
					}
				}
			}
			if err := push(hash); err != nil {
				return fail(err)
			}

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
