package evm

import (
	"errors"
	"math/big"
)

// Transaction decoding, enough of it to answer the question a signature asks:
// who signed these bytes. The EVM itself never sees a transaction, so this is
// separate from the interpreter: it is what turns a raw transaction into the
// signing hash that ecrecover needs, which makes the precompile useful outside a
// contract too.
//
// Three encodings are handled: the original list of nine fields, EIP-2930's
// typed transaction with an access list, and EIP-1559's with a fee cap and a
// priority fee. The type byte in front of a typed transaction is not part of its
// RLP; it is prepended to the signing payload as a single byte, which is the
// detail that makes a signing hash come out wrong if it is missed.

// ErrTransactionMalformed is returned for bytes that are not a transaction this
// package understands.
var ErrTransactionMalformed = errors.New("malformed transaction")

// AccessTuple is one entry of an EIP-2930 access list: an address and the
// storage keys the transaction expects to touch.
type AccessTuple struct {
	Address     Address
	StorageKeys [][32]byte
}

// Transaction is a decoded transaction. Fields that an encoding does not carry
// are nil or zero, and To is nil for a contract creation.
type Transaction struct {
	Type                 byte
	ChainID              *big.Int
	Nonce                uint64
	GasPrice             *big.Int
	MaxPriorityFeePerGas *big.Int
	MaxFeePerGas         *big.Int
	Gas                  uint64
	To                   *Address
	Value                *big.Int
	Data                 []byte
	AccessList           []AccessTuple
	// V is the legacy signature word; YParity is the typed transaction's
	// equivalent. R and S are the signature itself.
	V       *big.Int
	YParity uint64
	R, S    *big.Int
}

// DecodeTransaction reads a raw transaction, typed or legacy.
func DecodeTransaction(raw []byte) (*Transaction, error) {
	if len(raw) == 0 {
		return nil, ErrTransactionMalformed
	}
	if raw[0] >= 0xc0 { // a legacy transaction is a bare list
		item, err := RLPDecode(raw)
		if err != nil {
			return nil, err
		}
		return decodeLegacy(item)
	}
	switch raw[0] {
	case 0x01:
		return decodeTyped(raw[1:], 1)
	case 0x02:
		return decodeTyped(raw[1:], 2)
	}
	return nil, ErrTransactionMalformed
}

// decodeLegacy reads the nine-field list: nonce, gas price, gas, to, value,
// data, v, r, s.
func decodeLegacy(item rlpItem) (*Transaction, error) {
	fields, err := item.Items()
	if err != nil || len(fields) != 9 {
		return nil, ErrTransactionMalformed
	}
	tx := &Transaction{Type: 0}
	if tx.Nonce, err = fields[0].Uint64(); err != nil {
		return nil, err
	}
	if tx.GasPrice, err = fields[1].Uint(); err != nil {
		return nil, err
	}
	if tx.Gas, err = fields[2].Uint64(); err != nil {
		return nil, err
	}
	if tx.To, err = decodeTo(fields[3]); err != nil {
		return nil, err
	}
	if tx.Value, err = fields[4].Uint(); err != nil {
		return nil, err
	}
	if tx.Data, err = fields[5].Bytes(); err != nil {
		return nil, err
	}
	if tx.V, err = fields[6].Uint(); err != nil {
		return nil, err
	}
	if tx.R, err = fields[7].Uint(); err != nil {
		return nil, err
	}
	if tx.S, err = fields[8].Uint(); err != nil {
		return nil, err
	}
	tx.ChainID = ChainIDFromV(tx.V)
	return tx, nil
}

// decodeTyped reads an EIP-2930 or EIP-1559 transaction body, which differ only
// in how they carry the fee.
func decodeTyped(body []byte, txType byte) (*Transaction, error) {
	item, err := RLPDecode(body)
	if err != nil {
		return nil, err
	}
	fields, err := item.Items()
	if err != nil {
		return nil, ErrTransactionMalformed
	}
	want := 11
	if txType == 2 {
		want = 12
	}
	if len(fields) != want {
		return nil, ErrTransactionMalformed
	}
	tx := &Transaction{Type: txType}
	index := 0
	if tx.ChainID, err = fields[index].Uint(); err != nil {
		return nil, err
	}
	index++
	if tx.Nonce, err = fields[index].Uint64(); err != nil {
		return nil, err
	}
	index++
	if txType == 2 {
		if tx.MaxPriorityFeePerGas, err = fields[index].Uint(); err != nil {
			return nil, err
		}
		index++
		if tx.MaxFeePerGas, err = fields[index].Uint(); err != nil {
			return nil, err
		}
		index++
	} else {
		if tx.GasPrice, err = fields[index].Uint(); err != nil {
			return nil, err
		}
		index++
	}
	if tx.Gas, err = fields[index].Uint64(); err != nil {
		return nil, err
	}
	index++
	if tx.To, err = decodeTo(fields[index]); err != nil {
		return nil, err
	}
	index++
	if tx.Value, err = fields[index].Uint(); err != nil {
		return nil, err
	}
	index++
	if tx.Data, err = fields[index].Bytes(); err != nil {
		return nil, err
	}
	index++
	if tx.AccessList, err = decodeAccessList(fields[index]); err != nil {
		return nil, err
	}
	index++
	if tx.YParity, err = fields[index].Uint64(); err != nil {
		return nil, err
	}
	index++
	if tx.R, err = fields[index].Uint(); err != nil {
		return nil, err
	}
	index++
	if tx.S, err = fields[index].Uint(); err != nil {
		return nil, err
	}
	return tx, nil
}

// decodeTo reads a recipient: twenty bytes, or empty for a contract creation.
func decodeTo(item rlpItem) (*Address, error) {
	bytes, err := item.Bytes()
	if err != nil {
		return nil, err
	}
	if len(bytes) == 0 {
		return nil, nil
	}
	if len(bytes) != 20 {
		return nil, ErrTransactionMalformed
	}
	var address Address
	copy(address[:], bytes)
	return &address, nil
}

// decodeAccessList reads the list of [address, [storage keys]] pairs.
func decodeAccessList(item rlpItem) ([]AccessTuple, error) {
	entries, err := item.Items()
	if err != nil {
		return nil, ErrTransactionMalformed
	}
	out := make([]AccessTuple, 0, len(entries))
	for _, entry := range entries {
		pair, err := entry.Items()
		if err != nil || len(pair) != 2 {
			return nil, ErrTransactionMalformed
		}
		addressBytes, err := pair[0].Bytes()
		if err != nil || len(addressBytes) != 20 {
			return nil, ErrTransactionMalformed
		}
		var tuple AccessTuple
		copy(tuple.Address[:], addressBytes)
		keys, err := pair[1].Items()
		if err != nil {
			return nil, ErrTransactionMalformed
		}
		for _, key := range keys {
			keyBytes, err := key.Bytes()
			if err != nil || len(keyBytes) != 32 {
				return nil, ErrTransactionMalformed
			}
			var slot [32]byte
			copy(slot[:], keyBytes)
			tuple.StorageKeys = append(tuple.StorageKeys, slot)
		}
		out = append(out, tuple)
	}
	return out, nil
}

// ChainIDFromV is the chain id a legacy signature commits to, or nil when the
// transaction predates EIP-155 and commits to none.
func ChainIDFromV(v *big.Int) *big.Int {
	if v == nil || !v.IsUint64() || v.Uint64() < 35 {
		return nil
	}
	return new(big.Int).SetUint64((v.Uint64() - 35) / 2)
}
