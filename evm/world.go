package evm

import "math/big"

// Address is a 20-byte account address. Using a fixed array keeps the world map
// deterministic: iterating it never depends on insertion order.
type Address [20]byte

// AddressFromWord reads the low 20 bytes of a stack word as an address.
func AddressFromWord(v *big.Int) Address {
	var out Address
	bytes := v.Bytes()
	if len(bytes) > 20 {
		bytes = bytes[len(bytes)-20:]
	}
	copy(out[20-len(bytes):], bytes)
	return out
}

// Word returns the address as a stack word.
func (a Address) Word() *big.Int { return new(big.Int).SetBytes(a[:]) }

// Hex is the 0x-prefixed form, for messages and tests.
func (a Address) Hex() string {
	const digits = "0123456789abcdef"
	out := make([]byte, 42)
	out[0], out[1] = '0', 'x'
	for i, b := range a {
		out[2+i*2] = digits[b>>4]
		out[3+i*2] = digits[b&0x0f]
	}
	return string(out)
}

// Account is one account in the world: code, storage and balance.
type Account struct {
	Code    []byte
	Storage map[[32]byte]*big.Int
	Balance *big.Int
	// Nonce counts the contracts this account has created, which is half of
	// what a CREATE address is derived from.
	Nonce uint64
}

func newAccount() *Account {
	return &Account{Storage: map[[32]byte]*big.Int{}, Balance: new(big.Int)}
}

// World is the state a call runs against: every account it can read or touch.
//
// It is deliberately small. There is no trie, no nonce, no code hash and no
// refund bookkeeping, so it is a state model for executing calls, not a chain.
type World struct {
	Accounts map[Address]*Account
}

func NewWorld() *World { return &World{Accounts: map[Address]*Account{}} }

// SetCode installs code at an address, creating the account if needed.
func (w *World) SetCode(address Address, code []byte) {
	account := w.account(address)
	account.Code = append([]byte(nil), code...)
}

// SetBalance sets an account's balance.
func (w *World) SetBalance(address Address, balance *big.Int) {
	w.account(address).Balance = new(big.Int).Set(balance)
}

// Nonce returns an account's nonce, and increments it, which CREATE does before
// deriving the new address.
func (w *World) NextNonce(address Address) uint64 {
	account := w.account(address)
	nonce := account.Nonce
	account.Nonce++
	return nonce
}

// SetNonce sets an account's nonce, for setting up a test or a fixture.
func (w *World) SetNonce(address Address, nonce uint64) {
	w.account(address).Nonce = nonce
}

// SetStorage writes a slot, for setting up a test.
func (w *World) SetStorage(address Address, slot [32]byte, value *big.Int) {
	account := w.account(address)
	if value.Sign() == 0 {
		delete(account.Storage, slot)
		return
	}
	account.Storage[slot] = new(big.Int).Set(value)
}

// Account returns the account at an address, or nil when it does not exist.
func (w *World) Account(address Address) *Account {
	if w == nil {
		return nil
	}
	return w.Accounts[address]
}

func (w *World) account(address Address) *Account {
	if w.Accounts == nil {
		w.Accounts = map[Address]*Account{}
	}
	existing, ok := w.Accounts[address]
	if !ok {
		existing = newAccount()
		w.Accounts[address] = existing
	}
	return existing
}

// Clone copies the world deeply enough that a call cannot write back into the
// caller's copy: code slices are shared (they never change), storage and
// balances are copied.
func (w *World) Clone() *World {
	if w == nil {
		return NewWorld()
	}
	out := NewWorld()
	for address, account := range w.Accounts {
		copied := newAccount()
		copied.Code = account.Code
		if account.Balance != nil {
			copied.Balance = new(big.Int).Set(account.Balance)
		}
		for slot, value := range account.Storage {
			copied.Storage[slot] = new(big.Int).Set(value)
		}
		out.Accounts[address] = copied
	}
	return out
}
