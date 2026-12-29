package evm

import "testing"

func TestAccessSetStartsEmptyAndWarmsOnce(t *testing.T) {
	set := NewAccessSet()
	if addresses, slots := set.Counts(); addresses != 0 || slots != 0 {
		t.Fatalf("a new set has %d addresses and %d slots, want none", addresses, slots)
	}

	address := Address{0x11}
	if !set.TouchAddress(address) {
		t.Fatal("the first touch of an address should be cold")
	}
	if set.TouchAddress(address) {
		t.Fatal("the second touch of the same address should be warm")
	}
	if !set.IsWarmAddress(address) {
		t.Fatal("the address is not warm after being touched")
	}
	if set.IsWarmAddress(Address{0x12}) {
		t.Fatal("an untouched address came back warm")
	}

	var slot [32]byte
	slot[31] = 7
	if !set.TouchSlot(address, slot) {
		t.Fatal("the first touch of a slot should be cold")
	}
	if set.TouchSlot(address, slot) {
		t.Fatal("the second touch of the same slot should be warm")
	}
	// The same slot number in another account is a different slot.
	if !set.TouchSlot(Address{0x12}, slot) {
		t.Fatal("a slot in another account should be cold")
	}
	// Touching a slot does not warm its account: EIP-2929 keeps the two sets
	// separate, and only an account opcode adds to the address set.
	if addresses, slots := set.Counts(); addresses != 1 || slots != 2 {
		t.Fatalf("counts are %d addresses and %d slots, want 1 and 2", addresses, slots)
	}
}

func TestAccessSetWarmAddressDoesNotCharge(t *testing.T) {
	set := NewAccessSet()
	precompile := Address{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02}
	set.WarmAddress(precompile)
	if set.TouchAddress(precompile) {
		t.Fatal("an address warmed up front should not come back cold")
	}
}

func TestNilAccessSetIsSafe(t *testing.T) {
	// The interpreter always supplies a set, but a nil one must not panic and
	// must err towards charging.
	var set *AccessSet
	set.WarmAddress(Address{0x01})
	if !set.TouchAddress(Address{0x01}) {
		t.Fatal("a nil set should report every address as cold")
	}
	if set.IsWarmAddress(Address{0x01}) {
		t.Fatal("a nil set should have nothing warm")
	}
	if addresses, slots := set.Counts(); addresses != 0 || slots != 0 {
		t.Fatal("a nil set should have no counts")
	}
}
