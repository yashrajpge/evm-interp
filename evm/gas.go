package evm

// Gas is charged with the mainnet schedule where it is cheap to do so and a
// documented approximation where it is not. The README lists what is exact and
// what is not; the numbers here are the ones the tests pin.
const (
	GasZero        = 0
	GasBase        = 2
	GasVeryLow     = 3
	GasLow         = 5
	GasMid         = 8
	GasHigh        = 10
	GasExp         = 10
	GasExpByte     = 50
	GasCopyWord    = 3
	GasMemoryWord  = 3
	GasJumpdest    = 1
	GasCall        = 700
	GasCallValue   = 9000
	GasCallStipend = 2300
	GasBalance     = 100
	GasExtCode     = 100
	GasCreate      = 32000
	GasCreateWord  = 2
	GasCodeDeposit = 200

	// MaxCodeSize is EIP-170's limit on a contract's runtime code, in bytes, and
	// MaxInitCodeSize is EIP-3860's limit on the init code that produces it.
	MaxCodeSize     = 24576
	MaxInitCodeSize = 49152
	GasLog          = 375
	GasLogTopic     = 375
	GasLogByte      = 8
	GasKeccak       = 30
	GasKeccakWord   = 6
	GasSload        = 100
	GasSstoreSet    = 20000
	GasSstoreKeep   = 5000

	// EIP-2929 (Berlin) replaced the flat prices for storage and account reads
	// with a cold/warm pair: the first touch in an execution costs the cold
	// price, every later touch the warm one.
	WarmStorageReadCost   = 100
	ColdSloadCost         = 2100
	ColdAccountAccessCost = 2600

	// GasSstoreClearsSchedule is EIP-3529's refund for clearing a slot, and
	// GasRefundQuotient is the cap on what a transaction may take back: a fifth
	// of what it spent.
	GasSstoreClearsSchedule = 4800
	GasRefundQuotient       = 5
)

// memoryGas is the mainnet formula: three gas per word plus a quadratic term
// that makes large allocations expensive.
func memoryGas(words uint64) uint64 {
	return GasMemoryWord*words + words*words/512
}

// memoryCost is the cost of growing memory from the current size to cover
// offset+size bytes. Growing into memory already paid for costs nothing.
func memoryCost(current uint64, offset, size uint64) uint64 {
	if size == 0 {
		return 0
	}
	end := offset + size
	words := (end + 31) / 32
	currentWords := (current + 31) / 32
	if words <= currentWords {
		return 0
	}
	return memoryGas(words) - memoryGas(currentWords)
}
