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

// ErrSignatureMalleable is returned for a signature with a high s value. EIP-2
// made those invalid on mainnet: for every signature there is a second one with
// the same meaning and a different hash, and accepting both would let a third
// party change a transaction's hash without changing what it does.
var ErrSignatureMalleable = errors.New("signature has a high s value")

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

// IntrinsicGas is what a transaction costs before its first opcode runs: the
// base fee for existing at all, the calldata, the access list and, for a
// creation, the deposit for the account it makes and the EIP-3860 charge on its
// init code. A node rejects a transaction whose gas limit does not cover this,
// which is why it is worth computing rather than guessing.
func (t *Transaction) IntrinsicGas() uint64 {
	const (
		base            = 21000
		creation        = 32000
		calldataZero    = 4
		calldataNonZero = 16
		accessAddress   = 2400
		accessKey       = 1900
		initCodeWord    = 2
	)
	gas := uint64(base)
	if t.To == nil {
		gas += creation
		gas += initCodeWord * uint64((len(t.Data)+31)/32)
	}
	for _, b := range t.Data {
		if b == 0 {
			gas += calldataZero
		} else {
			gas += calldataNonZero
		}
	}
	for _, tuple := range t.AccessList {
		gas += accessAddress
		gas += accessKey * uint64(len(tuple.StorageKeys))
	}
	return gas
}

// SigningHash is the hash the sender signed: keccak256 over the transaction's
// fields with the signature removed, and with the type byte in front when the
// transaction is typed.
func (t *Transaction) SigningHash() []byte {
	switch t.Type {
	case 1:
		payload := RLPList(
			RLPUint(t.ChainID),
			RLPUint64(t.Nonce),
			RLPUint(t.GasPrice),
			RLPUint64(t.Gas),
			rlpTo(t.To),
			RLPUint(t.Value),
			RLPString(t.Data),
			rlpAccessList(t.AccessList),
		).Encode()
		return Keccak256(append([]byte{0x01}, payload...))
	case 2:
		payload := RLPList(
			RLPUint(t.ChainID),
			RLPUint64(t.Nonce),
			RLPUint(t.MaxPriorityFeePerGas),
			RLPUint(t.MaxFeePerGas),
			RLPUint64(t.Gas),
			rlpTo(t.To),
			RLPUint(t.Value),
			RLPString(t.Data),
			rlpAccessList(t.AccessList),
		).Encode()
		return Keccak256(append([]byte{0x02}, payload...))
	}
	fields := []rlpItem{
		RLPUint64(t.Nonce),
		RLPUint(t.GasPrice),
		RLPUint64(t.Gas),
		rlpTo(t.To),
		RLPUint(t.Value),
		RLPString(t.Data),
	}
	// EIP-155 put the chain id into the signed payload, which is what stops a
	// transaction signed for one chain from being replayed on another.
	if t.ChainID != nil {
		fields = append(fields, RLPUint(t.ChainID), RLPUint64(0), RLPUint64(0))
	}
	return Keccak256(RLPList(fields...).Encode())
}

// Sender recovers the address that signed the transaction.
func (t *Transaction) Sender() (Address, error) {
	recoveryID, err := t.recoveryID()
	if err != nil {
		return Address{}, err
	}
	address := recoverAddress(t.SigningHash(), recoveryID, t.R, t.S)
	if address == nil {
		return Address{}, ErrTransactionMalformed
	}
	return *address, nil
}

// recoveryID is the parity the signature needs: the legacy V encodes both the
// parity and, since EIP-155, the chain id.
func (t *Transaction) recoveryID() (int, error) {
	if t.R == nil || t.S == nil {
		return 0, ErrTransactionMalformed
	}
	// EIP-2: s must be in the lower half of the curve order.
	if t.S.Cmp(curveHalfN) > 0 {
		return 0, ErrSignatureMalleable
	}
	if t.Type != 0 {
		if t.YParity > 1 {
			return 0, ErrTransactionMalformed
		}
		return int(t.YParity), nil
	}
	if t.V == nil || !t.V.IsUint64() {
		return 0, ErrTransactionMalformed
	}
	v := t.V.Uint64()
	switch {
	case v == 27 || v == 28:
		return int(v - 27), nil
	case v >= 35:
		return int((v - 35) % 2), nil
	}
	return 0, ErrTransactionMalformed
}

// rlpTo encodes a recipient, using the empty string for a contract creation.
func rlpTo(to *Address) rlpItem {
	if to == nil {
		return RLPString(nil)
	}
	return RLPString(to[:])
}

// rlpAccessList encodes an access list.
func rlpAccessList(list []AccessTuple) rlpItem {
	entries := make([]rlpItem, 0, len(list))
	for _, tuple := range list {
		keys := make([]rlpItem, 0, len(tuple.StorageKeys))
		for _, slot := range tuple.StorageKeys {
			keys = append(keys, RLPString(slot[:]))
		}
		entries = append(entries, RLPList(RLPString(tuple.Address[:]), RLPList(keys...)))
	}
	return RLPList(entries...)
}

// Encode writes the transaction back out, signature included. Decoding a raw
// transaction and encoding it again must produce the same bytes; that round trip
// is what proves the decoder read every field correctly.
func (t *Transaction) Encode() []byte {
	if t.Type == 0 {
		return RLPList(
			RLPUint64(t.Nonce),
			RLPUint(t.GasPrice),
			RLPUint64(t.Gas),
			rlpTo(t.To),
			RLPUint(t.Value),
			RLPString(t.Data),
			RLPUint(t.V),
			RLPUint(t.R),
			RLPUint(t.S),
		).Encode()
	}
	fields := []rlpItem{RLPUint(t.ChainID), RLPUint64(t.Nonce)}
	if t.Type == 2 {
		fields = append(fields, RLPUint(t.MaxPriorityFeePerGas), RLPUint(t.MaxFeePerGas))
	} else {
		fields = append(fields, RLPUint(t.GasPrice))
	}
	fields = append(fields,
		RLPUint64(t.Gas),
		rlpTo(t.To),
		RLPUint(t.Value),
		RLPString(t.Data),
		rlpAccessList(t.AccessList),
		RLPUint64(t.YParity),
		RLPUint(t.R),
		RLPUint(t.S),
	)
	return append([]byte{t.Type}, RLPList(fields...).Encode()...)
}

// Hash is the transaction's identity: keccak256 of its signed encoding.
func (t *Transaction) Hash() []byte {
	return Keccak256(t.Encode())
}

// ErrGasLimitTooLow is returned for a transaction whose gas limit does not cover
// its intrinsic cost: no node would include it, because it cannot even pay for
// its own calldata.
var ErrGasLimitTooLow = errors.New("gas limit below the intrinsic cost")

// Validate checks the rules that do not need state: the signature is not
// malleable, the type is one this package understands, and the gas limit covers
// the intrinsic cost. Balance and nonce are not checked because there is no
// state here to check them against.
func (t *Transaction) Validate() error {
	switch t.Type {
	case 0, 1, 2:
	default:
		return ErrTransactionMalformed
	}
	if _, err := t.recoveryID(); err != nil {
		return err
	}
	if t.IntrinsicGas() > t.Gas {
		return ErrGasLimitTooLow
	}
	return nil
}

// EffectiveGasPrice is what the sender actually pays per gas at a given base fee.
// A legacy transaction pays its gas price; an EIP-1559 transaction pays the base
// fee plus its tip, capped by its fee cap. A nil return means the fee cap is
// below the base fee, so no block could include the transaction.
func (t *Transaction) EffectiveGasPrice(baseFee *big.Int) *big.Int {
	if t.Type != 2 {
		if t.GasPrice == nil {
			return nil
		}
		return new(big.Int).Set(t.GasPrice)
	}
	if t.MaxFeePerGas == nil || t.MaxPriorityFeePerGas == nil {
		return nil
	}
	if baseFee != nil && t.MaxFeePerGas.Cmp(baseFee) < 0 {
		return nil
	}
	price := new(big.Int).Set(t.MaxPriorityFeePerGas)
	if baseFee != nil {
		price.Add(price, baseFee)
	}
	if price.Cmp(t.MaxFeePerGas) > 0 {
		price.Set(t.MaxFeePerGas)
	}
	return price
}

// MaxCost is the most a transaction can take from its sender: the gas limit at
// the highest price it allows, plus the value it carries. That is the number a
// node checks the balance against before including it, so it is the one worth
// computing rather than the actual fee, which depends on the block.
func (t *Transaction) MaxCost() *big.Int {
	price := t.GasPrice
	if t.Type == 2 {
		price = t.MaxFeePerGas
	}
	cost := new(big.Int).Set(t.Value)
	if price != nil {
		cost.Add(cost, new(big.Int).Mul(new(big.Int).SetUint64(t.Gas), price))
	}
	return cost
}
