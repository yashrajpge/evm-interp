package evm

import "math/big"

// Memory is the volatile byte array. It grows in 32-byte words on access and
// never shrinks, exactly like the real thing, and every growth is charged to
// gas by the interpreter.
type Memory struct {
	data []byte
}

func NewMemory() *Memory { return &Memory{} }

// Size is the number of bytes currently allocated.
func (m *Memory) Size() int { return len(m.data) }

// growTo extends the array so that offset+size fits, zero-filled.
func (m *Memory) growTo(offset, size uint64) {
	if size == 0 {
		return
	}
	end := offset + size
	// Memory is measured in 32-byte words: MSIZE has to be a multiple of 32,
	// which is why the allocation is rounded up rather than grown to fit exactly.
	end = (end + 31) / 32 * 32
	for uint64(len(m.data)) < end {
		m.data = append(m.data, 0)
	}
}

// Read returns size bytes starting at offset, zero-filled past the current end.
func (m *Memory) Read(offset, size uint64) []byte {
	out := make([]byte, size)
	if size == 0 {
		return out
	}
	m.growTo(offset, size)
	copy(out, m.data[offset:offset+size])
	return out
}

// Write copies payload at offset, growing the array as needed.
func (m *Memory) Write(offset uint64, payload []byte) {
	if len(payload) == 0 {
		return
	}
	m.growTo(offset, uint64(len(payload)))
	copy(m.data[offset:], payload)
}

// StoreByte stores one byte at offset.
func (m *Memory) StoreByte(offset uint64, value byte) {
	m.growTo(offset, 1)
	m.data[offset] = value
}

// Data returns the allocated bytes.
func (m *Memory) Data() []byte { return m.data }

// wordAt reads a 32-byte word, which is how MLOAD sees memory.
func (m *Memory) wordAt(offset uint64) *big.Int {
	return new(big.Int).SetBytes(m.Read(offset, 32))
}
