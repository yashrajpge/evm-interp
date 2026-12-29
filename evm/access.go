package evm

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
