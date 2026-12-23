package evm

import (
	"errors"
	"math/big"
)

// StackLimit is the EVM's stack depth. Pushing past it is an exceptional halt,
// not a wrapped stack.
const StackLimit = 1024

// ErrStackUnderflow is returned when an instruction reads more operands than
// the stack holds. The real EVM treats it as an exceptional halt that consumes
// all remaining gas, which the interpreter does too.
var ErrStackUnderflow = errors.New("stack underflow")

// ErrStackOverflow is returned when a push would exceed StackLimit.
var ErrStackOverflow = errors.New("stack overflow")

// Stack is the operand stack. Words are big.Int values kept in [0, 2^256).
type Stack struct {
	items []*big.Int
}

func NewStack() *Stack { return &Stack{items: make([]*big.Int, 0, 64)} }

func (s *Stack) Len() int { return len(s.items) }

func (s *Stack) Push(word *big.Int) error {
	if len(s.items) >= StackLimit {
		return ErrStackOverflow
	}
	s.items = append(s.items, word)
	return nil
}

func (s *Stack) Pop() (*big.Int, error) {
	if len(s.items) == 0 {
		return nil, ErrStackUnderflow
	}
	last := len(s.items) - 1
	word := s.items[last]
	s.items = s.items[:last]
	return word, nil
}

// Peek returns the n-th item from the top without removing it: Peek(0) is the
// top. DUP and SWAP are defined in these terms.
func (s *Stack) Peek(n int) (*big.Int, error) {
	if n < 0 || n >= len(s.items) {
		return nil, ErrStackUnderflow
	}
	return s.items[len(s.items)-1-n], nil
}

// Set replaces the n-th item from the top.
func (s *Stack) Set(n int, word *big.Int) error {
	if n < 0 || n >= len(s.items) {
		return ErrStackUnderflow
	}
	s.items[len(s.items)-1-n] = word
	return nil
}

// Swap exchanges the top with the n-th item from the top.
func (s *Stack) Swap(n int) error {
	if n < 0 || n >= len(s.items) {
		return ErrStackUnderflow
	}
	top := len(s.items) - 1
	other := top - n
	s.items[top], s.items[other] = s.items[other], s.items[top]
	return nil
}

// Data returns the stack from the bottom up, which is what a test vector wants
// to compare against.
func (s *Stack) Data() []*big.Int { return s.items }
