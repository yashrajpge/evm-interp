package evm

import "math/big"

// EIP-2929 changes gas from "every read costs the same" to "the first touch of
// an address or a storage slot in a transaction costs more". The set below is
// what makes that possible: it lives for the whole execution, is shared by
// every frame, and remembers what has already been touched.
//
// The rule it implements: a cold address costs ColdAccountAccessCost, a warm one
// WarmStorageReadCost; a cold storage slot costs ColdSloadCost, a warm one
// WarmStorageReadCost. A revert does not put anything back in the set, which is
// the behaviour EIP-2929 specifies and the reason a slot stays warm after a
// failed call.
type AccessSet struct {
	addresses map[Address]struct{}
	slots     map[accessSlot]struct{}
	original  map[accessSlot]*big.Int
	refund    int64
}

type accessSlot struct {
	address Address
	slot    [32]byte
}

// NewAccessSet returns an empty set. Addresses are warmed as they are touched;
// the caller is responsible for the ones EIP-2929 says start warm, which the
// interpreter does when it creates the set for a top-level execution.
func NewAccessSet() *AccessSet {
	return &AccessSet{
		addresses: map[Address]struct{}{},
		slots:     map[accessSlot]struct{}{},
		original:  map[accessSlot]*big.Int{},
	}
}

// WarmAddress marks an address as touched without charging for it. This is for
// the entries that start warm: the sender, the call target and the precompiles.
func (a *AccessSet) WarmAddress(address Address) {
	if a == nil {
		return
	}
	a.addresses[address] = struct{}{}
}

// TouchAddress marks an address as touched and reports whether it was cold
// before this call, which is what decides the charge.
func (a *AccessSet) TouchAddress(address Address) (cold bool) {
	if a == nil {
		// Without a set every access looks cold. That is the safe direction: it
		// overcharges rather than undercharges, and the interpreter always
		// supplies one.
		return true
	}
	if _, ok := a.addresses[address]; ok {
		return false
	}
	a.addresses[address] = struct{}{}
	return true
}

// TouchSlot is the same for a storage slot of a particular account.
func (a *AccessSet) TouchSlot(address Address, slot [32]byte) (cold bool) {
	if a == nil {
		return true
	}
	key := accessSlot{address: address, slot: slot}
	if _, ok := a.slots[key]; ok {
		return false
	}
	a.slots[key] = struct{}{}
	return true
}

// IsWarmAddress and IsWarmSlot answer without touching, which is what a test
// or a caller inspecting the state needs.
func (a *AccessSet) IsWarmAddress(address Address) bool {
	if a == nil {
		return false
	}
	_, ok := a.addresses[address]
	return ok
}

func (a *AccessSet) IsWarmSlot(address Address, slot [32]byte) bool {
	if a == nil {
		return false
	}
	_, ok := a.slots[accessSlot{address: address, slot: slot}]
	return ok
}

// Counts returns how many addresses and slots are warm, so a test can check
// that nothing unexpected was added.
func (a *AccessSet) Counts() (addresses, slots int) {
	if a == nil {
		return 0, 0
	}
	return len(a.addresses), len(a.slots)
}

// accessCost is the EIP-2929 price for touching an address.
func accessCost(set *AccessSet, address Address) uint64 {
	if set.TouchAddress(address) {
		return ColdAccountAccessCost
	}
	return WarmStorageReadCost
}

// slotAccessCost is the same for one storage slot of an account.
func slotAccessCost(set *AccessSet, address Address, slot [32]byte) uint64 {
	if set.TouchSlot(address, slot) {
		return ColdSloadCost
	}
	return WarmStorageReadCost
}

// Refund is the EIP-3529 refund counter, in gas. It lives with the access set
// because both span the whole execution: a refund earned in one frame and spent
// in another is one counter, and a reverted frame takes its own back.
func (a *AccessSet) AddRefund(gas int64) {
	if a == nil {
		return
	}
	a.refund += gas
}

// RefundNow returns the counter as it stands.
func (a *AccessSet) RefundNow() int64 {
	if a == nil {
		return 0
	}
	return a.refund
}

// SetRefund restores the counter, which is what a revert does.
func (a *AccessSet) SetRefund(gas int64) {
	if a == nil {
		return
	}
	a.refund = gas
}

// RecordOriginal returns the value a slot held when this execution first touched
// it, recording the value passed in if this is the first touch. EIP-2200 prices
// a write against that original value, so it has to be captured before the first
// write rather than read back later.
func (a *AccessSet) RecordOriginal(address Address, slot [32]byte, current *big.Int) *big.Int {
	if a == nil {
		if current == nil {
			return new(big.Int)
		}
		return new(big.Int).Set(current)
	}
	key := accessSlot{address: address, slot: slot}
	if original, ok := a.original[key]; ok {
		return original
	}
	original := new(big.Int)
	if current != nil {
		original.Set(current)
	}
	a.original[key] = original
	return original
}
