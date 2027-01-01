package evm

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
)

// Two real mainnet transactions, checked against what the network reports for
// them. The bytes are the transaction as broadcast, so a decoder that reads a
// field wrongly fails the round trip before it can produce a wrong sender.

// Transaction 0x7dc5828ebc5a96c68f42cb378e7643fab251dfad094710c16c9cd8fbde330552,
// block 0x1981451, legacy, EIP-155 (v = 37, so chain id 1).
const legacyTransactionHex = "f86a068442dabf20825208940f00535fd464eb18dca1636f4ee24f995c8f0e4a8717d05935b4f2c58025a0f3659e00b4e2473287483ee669b54eb2bad344bf29bd236368ad2a5e98ad50f4a04eb2f973afc7f040868dfe5a1501583c9d85194361df35d9477d241512966b3a"

// Transaction 0x4d9c513dd7eb341fa7fc17ab4482a26de22d94cfd4bf4bcd8fcfacb1e6fcc7f9,
// block 0x196894b, type 2, yParity 0.
const typedTransactionHex = "02f901930182272d8404ffb32b840d0bb0ab8301789d94d189b5649d7e5ad8b0a9c4ea82dfbff22160dbf080b9012474fa41210000000000000000000000000000000000000000000000000000000000000060a9bc3abb9da36fef86dd6d0e561fa71576bfe76b3d179985bf60cd0bf3a72dc920cabd672801cff2e904fe94a467e81a66ce1b8f3428bb24daf9d5017e853baf0000000000000000000000000000000000000000000000000000000000000098dac17f958d2ee523a2206206994597c13d831ec700000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000044a9059cbb00000000000000000000000028d979f778370a4650e7199421a9d9682ff9c988000000000000000000000000000000000000000000000000000000013f5cccac0000000000000000c080a02f4f9bb364fdc69380a5b39b271532aab757c69d7f1862b01b7981685e4cf5bba02f1037df06387850bc5aebb7fbed7df1470a810373a61c674164ba24276bdeae"

func TestLegacyMainnetTransactionRoundTrip(t *testing.T) {
	raw, err := hex.DecodeString(legacyTransactionHex)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := DecodeTransaction(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if tx.Type != 0 {
		t.Fatalf("type = %d, want 0", tx.Type)
	}
	if !bytes.Equal(tx.Encode(), raw) {
		t.Fatal("re-encoding the transaction did not reproduce the bytes")
	}
	if got := hex.EncodeToString(tx.Hash()); got != "7dc5828ebc5a96c68f42cb378e7643fab251dfad094710c16c9cd8fbde330552" {
		t.Fatalf("hash = %s, want the published transaction hash", got)
	}
	if tx.ChainID == nil || tx.ChainID.Int64() != 1 {
		t.Fatalf("chain id = %v, want 1", tx.ChainID)
	}
	if tx.To == nil {
		t.Fatal("the transaction has a recipient")
	}
	sender, err := tx.Sender()
	if err != nil {
		t.Fatalf("sender: %v", err)
	}
	if sender.Hex() != "0xe80c50632eeab677519a073ad95c69893f0852d4" {
		t.Fatalf("sender = %s, want the address the network reports", sender.Hex())
	}
}

func TestTypedMainnetTransactionRoundTrip(t *testing.T) {
	raw, err := hex.DecodeString(typedTransactionHex)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := DecodeTransaction(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if tx.Type != 2 {
		t.Fatalf("type = %d, want 2", tx.Type)
	}
	if !bytes.Equal(tx.Encode(), raw) {
		t.Fatal("re-encoding the transaction did not reproduce the bytes")
	}
	if got := hex.EncodeToString(tx.Hash()); got != "4d9c513dd7eb341fa7fc17ab4482a26de22d94cfd4bf4bcd8fcfacb1e6fcc7f9" {
		t.Fatalf("hash = %s, want the published transaction hash", got)
	}
	if tx.MaxFeePerGas == nil || tx.MaxPriorityFeePerGas == nil {
		t.Fatal("a type 2 transaction carries both fee fields")
	}
	sender, err := tx.Sender()
	if err != nil {
		t.Fatalf("sender: %v", err)
	}
	if sender.Hex() != "0xff3227f2da4503a4dc2f0d105fddef2c317ba086" {
		t.Fatalf("sender = %s, want the address the network reports", sender.Hex())
	}
	// The signing hash is the one the ecrecover tests already use, which ties
	// the transaction decoder to the precompile it feeds.
	wantSigningHash := "6cee1f9750dc521b4ab3d6dc60a84e04e60a0823f659db5db65b546f3de08531"
	if got := hex.EncodeToString(tx.SigningHash()); got != wantSigningHash {
		t.Fatalf("signing hash = %s, want %s", got, wantSigningHash)
	}
}

func TestDecodeRejectsMalformedTransactions(t *testing.T) {
	cases := []struct{ name, hex string }{
		{"empty", ""},
		{"unknown type", "05c0"},
		{"legacy list with eight fields", "c88080808080808080"},
		{"trailing bytes", "c0c0"},
		{"typed body that is not a list", "02" + "80"},
	}
	for _, c := range cases {
		raw, err := hex.DecodeString(c.hex)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if _, err := DecodeTransaction(raw); err == nil {
			t.Errorf("%s: decoded without an error", c.name)
		}
	}
}

// TestTypedAccessListTransactionRoundTrip covers EIP-2930, which no recent
// mainnet block still contains. The transaction is built here rather than taken
// from the chain, so this checks the encoding and the access list decoding, not
// a signature: the two mainnet tests above are what anchor recovery.
func TestTypedAccessListTransactionRoundTrip(t *testing.T) {
	to := Address{0x99}
	var slot [32]byte
	slot[31] = 3
	tx := &Transaction{
		Type:     1,
		ChainID:  big.NewInt(1),
		Nonce:    7,
		GasPrice: big.NewInt(20_000_000_000),
		Gas:      21000,
		To:       &to,
		Value:    big.NewInt(1_000_000),
		Data:     nil,
		AccessList: []AccessTuple{{
			Address:     Address{0x77},
			StorageKeys: [][32]byte{slot},
		}},
		YParity: 1,
		R:       big.NewInt(0x1234),
		S:       big.NewInt(0x5678),
	}
	raw := tx.Encode()
	if raw[0] != 0x01 {
		t.Fatalf("type byte is %#x, want 0x01", raw[0])
	}
	decoded, err := DecodeTransaction(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(decoded.AccessList) != 1 || decoded.AccessList[0].Address != (Address{0x77}) {
		t.Fatalf("access list decoded as %+v", decoded.AccessList)
	}
	if len(decoded.AccessList[0].StorageKeys) != 1 || decoded.AccessList[0].StorageKeys[0] != slot {
		t.Fatalf("storage keys decoded as %v", decoded.AccessList[0].StorageKeys)
	}
	if !bytes.Equal(decoded.Encode(), raw) {
		t.Fatal("re-encoding the transaction did not reproduce the bytes")
	}
	if decoded.GasPrice.Cmp(tx.GasPrice) != 0 {
		t.Fatalf("gas price = %s, want %s", decoded.GasPrice, tx.GasPrice)
	}
}

func TestSenderRejectsAHighSValue(t *testing.T) {
	// EIP-2: for every signature there is a twin with s replaced by n - s and the
	// other recovery id, and mainnet accepts only the low one. Taking a real
	// transaction and malleating it is the cheapest way to be sure the check is
	// on the path a sender takes.
	raw, err := hex.DecodeString(legacyTransactionHex)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := DecodeTransaction(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	tx.S = new(big.Int).Sub(curveN, tx.S)
	if tx.V.Uint64() == 27 || tx.V.Uint64() == 28 {
		tx.V = big.NewInt(55 - tx.V.Int64()) // 27 <-> 28
	} else {
		tx.V = new(big.Int).Add(tx.V, big.NewInt(1))
	}
	if _, err := tx.Sender(); !errors.Is(err, ErrSignatureMalleable) {
		t.Fatalf("sender of a malleated signature returned %v, want ErrSignatureMalleable", err)
	}
}

func TestIntrinsicGas(t *testing.T) {
	cases := []struct {
		name string
		tx   *Transaction
		want uint64
	}{
		{
			name: "a plain transfer",
			tx:   &Transaction{To: &Address{0x01}},
			want: 21000,
		},
		{
			name: "calldata costs 16 a non-zero byte and 4 a zero byte",
			tx:   &Transaction{To: &Address{0x01}, Data: []byte{0x00, 0x01, 0x00}},
			want: 21000 + 4 + 16 + 4,
		},
		{
			name: "a creation pays the deposit and the init code words",
			tx:   &Transaction{Data: make([]byte, 33)},
			want: 21000 + 32000 + 2*2 + 33*4,
		},
		{
			name: "an access list costs 2400 an address and 1900 a key",
			tx: &Transaction{
				To: &Address{0x01},
				AccessList: []AccessTuple{{
					Address:     Address{0x02},
					StorageKeys: [][32]byte{{}, {}},
				}},
			},
			want: 21000 + 2400 + 2*1900,
		},
	}
	for _, c := range cases {
		if got := c.tx.IntrinsicGas(); got != c.want {
			t.Errorf("%s: intrinsic gas = %d, want %d", c.name, got, c.want)
		}
	}
}

func TestIntrinsicGasOfRealTransactionsFitsTheGasLimit(t *testing.T) {
	// A node would not have accepted these if the limit did not cover the
	// intrinsic cost, so this checks the computation against mainnet's own
	// answer rather than against itself.
	for _, hexString := range []string{legacyTransactionHex, typedTransactionHex} {
		raw, err := hex.DecodeString(hexString)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := DecodeTransaction(raw)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		intrinsic := tx.IntrinsicGas()
		if intrinsic > tx.Gas {
			t.Fatalf("intrinsic gas %d exceeds the gas limit %d", intrinsic, tx.Gas)
		}
		if intrinsic < 21000 {
			t.Fatalf("intrinsic gas %d is below the base cost", intrinsic)
		}
	}
}

func TestValidate(t *testing.T) {
	for _, hexString := range []string{legacyTransactionHex, typedTransactionHex} {
		raw, err := hex.DecodeString(hexString)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := DecodeTransaction(raw)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if err := tx.Validate(); err != nil {
			t.Fatalf("a real mainnet transaction failed validation: %v", err)
		}
	}

	// A gas limit below the intrinsic cost is rejected.
	cheap := &Transaction{Type: 0, Gas: 20999, R: big.NewInt(1), S: big.NewInt(1), V: big.NewInt(27), To: &Address{0x01}}
	if err := cheap.Validate(); !errors.Is(err, ErrGasLimitTooLow) {
		t.Fatalf("validate returned %v, want ErrGasLimitTooLow", err)
	}

	// A type this package does not decode is rejected rather than guessed at.
	unknown := &Transaction{Type: 3, Gas: 100000, R: big.NewInt(1), S: big.NewInt(1)}
	if err := unknown.Validate(); !errors.Is(err, ErrTransactionMalformed) {
		t.Fatalf("validate returned %v for type 3, want ErrTransactionMalformed", err)
	}
}

// Transaction 0xfbe52755a10632b8adc2737274c8cedded52ca9c9e2712c67cc78bf712f6270e
// creates a contract. Its sender is 0x7cc5066d258b697f9e51ad974d9e5fadbed483d3
// and the contract the network recorded is 0xd5bff81cc3ce2c86439aaedaf091c0f788c6bb40,
// which is what CREATE derives from the sender and its nonce. That makes this a
// check of the decoder, the RLP encoder and the address derivation together
// against a result no part of this repository produced.
const creationTransactionHex = "02f911140182045e0a8416fa183f830affff8080b910bd60a060405234801561000f575f5ffd5b50604051610f9d380380610f9d83398101604081905261002e91610300565b818585600361003d8382610436565b50600461004a8282610436565b5050506001600160a01b03811661007b57604051631e4fbdf760e01b81525f60048201526024015b60405180910390fd5b610084816100b4565b5060ff81166080526100aa8261009b83600a6105ed565b6100a59086610602565b610105565b505050505061062c565b600580546001600160a01b038381166001600160a01b0319831681179093556040519116919082907f8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0905f90a35050565b6001600160a01b03821661012e5760405163ec442f0560e01b81525f6004820152602401610072565b6101395f838361013d565b5050565b6001600160a01b038316610167578060025f82825461015c9190610619565b909155506101d79050565b6001600160a01b0383165f90815260208190526040902054818110156101b95760405163391434e360e21b81526001600160a01b03851660048201526024810182905260448101839052606401610072565b6001600160a01b0384165f9081526020819052604090209082900390555b6001600160a01b0382166101f357600280548290039055610211565b6001600160a01b0382165f9081526020819052604090208054820190555b816001600160a01b0316836001600160a01b03167fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef8360405161025691815260200190565b60405180910390a3505050565b634e487b7160e01b5f52604160045260245ffd5b5f82601f830112610286575f5ffd5b81516001600160401b0381111561029f5761029f610263565b604051601f8201601f19908116603f011681016001600160401b03811182821017156102cd576102cd610263565b6040528181528382016020018510156102e4575f5ffd5b8160208501602083015e5f918101602001919091529392505050565b5f5f5f5f5f60a08688031215610314575f5ffd5b85516001600160401b03811115610329575f5ffd5b61033588828901610277565b602088015190965090506001600160401b03811115610352575f5ffd5b61035e88828901610277565b60408801516060890151919650945090506001600160a01b0381168114610383575f5ffd5b608087015190925060ff81168114610399575f5ffd5b809150509295509295909350565b600181811c908216806103bb57607f821691505b6020821081036103d957634e487b7160e01b5f52602260045260245ffd5b50919050565b601f821115610431578282111561043157805f5260205f20601f840160051c602085101561040a57505f5b90810190601f840160051c035f5b8181101561042d575f83820155600101610418565b5050505b505050565b81516001600160401b0381111561044f5761044f610263565b6104638161045d84546103a7565b846103df565b6020601f821160018114610495575f831561047e5750848201515b5f19600385901b1c1916600184901b1784556104ed565b5f84815260208120601f198516915b828110156104c457878501518255602094850194600190920191016104a4565b50848210156104e157868401515f19600387901b60f8161c191681555b505060018360011b0184555b5050505050565b634e487b7160e01b5f52601160045260245ffd5b6001815b600184111561054357808504811115610527576105276104f4565b600184161561053557908102905b60019390931c92800261050c565b935093915050565b5f82610559575060016105e7565b8161056557505f6105e7565b816001811461057b5760028114610585576105a1565b60019150506105e7565b60ff841115610596576105966104f4565b50506001821b6105e7565b5060208310610133831016604e8410600b84101617156105c4575081810a6105e7565b6105d05f198484610508565b805f19048211156105e3576105e36104f4565b0290505b92915050565b5f6105fb60ff84168361054b565b9392505050565b80820281158282048414176105e7576105e76104f4565b808201808211156105e7576105e76104f4565b6080516109596106445f395f61016101526109595ff3fe608060405234801561000f575f5ffd5b50600436106100f0575f3560e01c806370a082311161009357806395d89b411161006357806395d89b4114610211578063a9059cbb14610219578063dd62ed3e1461022c578063f2fde38b14610264575f5ffd5b806370a08231146101b3578063715018a6146101db57806379cc6790146101e35780638da5cb5b146101f6575f5ffd5b806323b872dd116100ce57806323b872dd14610147578063313ce5671461015a57806340c10f191461018b57806342966c68146101a0575f5ffd5b806306fdde03146100f4578063095ea7b31461011257806318160ddd14610135575b5f5ffd5b6100fc610277565b60405161010991906107b2565b60405180910390f35b610125610120366004610802565b610307565b6040519015158152602001610109565b6002545b604051908152602001610109565b61012561015536600461082a565b610320565b60405160ff7f0000000000000000000000000000000000000000000000000000000000000000168152602001610109565b61019e610199366004610802565b610343565b005b61019e6101ae366004610864565b610359565b6101396101c136600461087b565b6001600160a01b03165f9081526020819052604090205490565b61019e610366565b61019e6101f1366004610802565b610379565b6005546040516001600160a01b039091168152602001610109565b6100fc61038e565b610125610227366004610802565b61039d565b61013961023a36600461089b565b6001600160a01b039182165f90815260016020908152604080832093909416825291909152205490565b61019e61027236600461087b565b6103aa565b606060038054610286906108cc565b80601f01602080910402602001604051908101604052809291908181526020018280546102b2906108cc565b80156102fd5780601f106102d4576101008083540402835291602001916102fd565b820191905f5260205f20905b8154815290600101906020018083116102e057829003601f168201915b5050505050905090565b5f336103148185856103e9565b60019150505b92915050565b5f3361032d8582856103fb565b610338858585610477565b506001949350505050565b61034b6104d4565b6103558282610501565b5050565b6103633382610535565b50565b61036e6104d4565b6103775f610569565b565b6103848233836103fb565b6103558282610535565b606060048054610286906108cc565b5f33610314818585610477565b6103b26104d4565b6001600160a01b0381166103e057604051631e4fbdf760e01b81525f60048201526024015b60405180910390fd5b61036381610569565b6103f683838360016105ba565b505050565b6001600160a01b038381165f908152600160209081526040808320938616835292905220545f19811015610471578181101561046357604051637dc7a0d960e11b81526001600160a01b038416600482015260248101829052604481018390526064016103d7565b61047184848484035f6105ba565b50505050565b6001600160a01b0383166104a057604051634b637e8f60e11b81525f60048201526024016103d7565b6001600160a01b0382166104c95760405163ec442f0560e01b81525f60048201526024016103d7565b6103f683838361068c565b6005546001600160a01b031633146103775760405163118cdaa760e01b81523360048201526024016103d7565b6001600160a01b03821661052a5760405163ec442f0560e01b81525f60048201526024016103d7565b6103555f838361068c565b6001600160a01b03821661055e57604051634b637e8f60e11b81525f60048201526024016103d7565b610355825f8361068c565b600580546001600160a01b038381166001600160a01b0319831681179093556040519116919082907f8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0905f90a35050565b6001600160a01b0384166105e35760405163e602df0560e01b81525f60048201526024016103d7565b6001600160a01b03831661060c57604051634a1406b160e11b81525f60048201526024016103d7565b6001600160a01b038085165f908152600160209081526040808320938716835292905220829055801561047157826001600160a01b0316846001600160a01b03167f8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b9258460405161067e91815260200190565b60405180910390a350505050565b6001600160a01b0383166106b6578060025f8282546106ab9190610904565b909155506107269050565b6001600160a01b0383165f90815260208190526040902054818110156107085760405163391434e360e21b81526001600160a01b038516600482015260248101829052604481018390526064016103d7565b6001600160a01b0384165f9081526020819052604090209082900390555b6001600160a01b03821661074257600280548290039055610760565b6001600160a01b0382165f9081526020819052604090208054820190555b816001600160a01b0316836001600160a01b03167fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef836040516107a591815260200190565b60405180910390a3505050565b602081525f82518060208401528060208501604085015e5f604082850101526040601f19601f83011684010191505092915050565b80356001600160a01b03811681146107fd575f5ffd5b919050565b5f5f60408385031215610813575f5ffd5b61081c836107e7565b946020939093013593505050565b5f5f5f6060848603121561083c575f5ffd5b610845846107e7565b9250610853602085016107e7565b929592945050506040919091013590565b5f60208284031215610874575f5ffd5b5035919050565b5f6020828403121561088b575f5ffd5b610894826107e7565b9392505050565b5f5f604083850312156108ac575f5ffd5b6108b5836107e7565b91506108c3602084016107e7565b90509250929050565b600181811c908216806108e057607f821691505b6020821081036108fe57634e487b7160e01b5f52602260045260245ffd5b50919050565b8082018082111561031a57634e487b7160e01b5f52601160045260245ffdfea2646970667358221220db2fcef38d016d7bcc68b5360e373e88f72f13b9613ef8ab20af699cadb192f864736f6c6343000826003300000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000e0000000000000000000000000000000000000000000000000000000003b9aca000000000000000000000000007cc5066d258b697f9e51ad974d9e5fadbed483d30000000000000000000000000000000000000000000000000000000000000012000000000000000000000000000000000000000000000000000000000000000b536572756d46696e6e656e00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000035345460000000000000000000000000000000000000000000000000000000000c001a04f332502378bfe04e4fa806ccdd70a8d5c37b997f01b320925bd484ac90707fda069338a9b3e3521f9cfd6fdff99572861c83a2136e82159eedd5f40ddc0d15ce3"

func TestCreationTransactionAddressMatchesTheChain(t *testing.T) {
	raw, err := hex.DecodeString(creationTransactionHex)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := DecodeTransaction(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if tx.To != nil {
		t.Fatalf("the transaction has a recipient %s; it should be a creation", tx.To.Hex())
	}
	if err := tx.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	sender, err := tx.Sender()
	if err != nil {
		t.Fatalf("sender: %v", err)
	}
	if sender.Hex() != "0x7cc5066d258b697f9e51ad974d9e5fadbed483d3" {
		t.Fatalf("sender = %s", sender.Hex())
	}
	created := CreateAddress(sender, tx.Nonce)
	if created.Hex() != "0xd5bff81cc3ce2c86439aaedaf091c0f788c6bb40" {
		t.Fatalf("created address = %s, want the contract the network recorded", created.Hex())
	}
}

func TestEffectiveGasPrice(t *testing.T) {
	// The two real transactions give the two shapes: a legacy one pays its gas
	// price whatever the base fee, a type 2 one pays the base fee plus its tip
	// capped by its fee cap.
	legacyRaw, _ := hex.DecodeString(legacyTransactionHex)
	legacy, err := DecodeTransaction(legacyRaw)
	if err != nil {
		t.Fatal(err)
	}
	if got := legacy.EffectiveGasPrice(big.NewInt(1_000_000_000)); got.Cmp(legacy.GasPrice) != 0 {
		t.Fatalf("legacy price = %s, want its gas price %s", got, legacy.GasPrice)
	}

	typedRaw, _ := hex.DecodeString(typedTransactionHex)
	typed, err := DecodeTransaction(typedRaw)
	if err != nil {
		t.Fatal(err)
	}
	// A base fee low enough that the fee cap binds.
	lowBase := new(big.Int).Sub(typed.MaxFeePerGas, typed.MaxPriorityFeePerGas)
	if got := typed.EffectiveGasPrice(lowBase); got.Cmp(typed.MaxFeePerGas) != 0 {
		t.Fatalf("price at a low base fee = %s, want the fee cap %s", got, typed.MaxFeePerGas)
	}
	// A base fee that leaves the tip intact.
	zeroBase := big.NewInt(0)
	if got := typed.EffectiveGasPrice(zeroBase); got.Cmp(typed.MaxPriorityFeePerGas) != 0 {
		t.Fatalf("price at base fee 0 = %s, want the tip %s", got, typed.MaxPriorityFeePerGas)
	}
	// A base fee above the fee cap makes the transaction unincludable.
	tooHigh := new(big.Int).Add(typed.MaxFeePerGas, big.NewInt(1))
	if got := typed.EffectiveGasPrice(tooHigh); got != nil {
		t.Fatalf("price above the fee cap = %s, want nil", got)
	}
	// The real transaction was included, so its cap must cover its tip.
	if typed.MaxFeePerGas.Cmp(typed.MaxPriorityFeePerGas) < 0 {
		t.Fatal("the fee cap is below the tip in a transaction that was mined")
	}
}

// TestPreEIP155SigningHash covers the branch no mainnet transaction reaches any
// more: before EIP-155 the signing payload was the six fields alone, with no
// chain id, and v was 27 or 28. The transaction here is constructed and signed
// with the test helper rather than taken from the chain, so this checks the
// branch works, not that a historical transaction decodes: the mainnet anchors
// above cover the decoding.
func TestPreEIP155SigningHash(t *testing.T) {
	d, _ := new(big.Int).SetString("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef", 16)
	k, _ := new(big.Int).SetString("cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe", 16)
	to := Address{0x55}
	tx := &Transaction{
		Type:     0,
		Nonce:    3,
		GasPrice: big.NewInt(20_000_000_000),
		Gas:      21000,
		To:       &to,
		Value:    big.NewInt(1e15),
	}

	// Sign the pre-155 payload, then set v to 27 plus the recovery id.
	hash := tx.SigningHash()
	r, s, recoveryID := signForTest(d, hash, k)
	// A signer normalises to the low half of the curve order, which is what
	// EIP-2 requires; the test helper signs the raw value, so do it here and
	// flip the recovery id with it.
	if s.Cmp(curveHalfN) > 0 {
		s = new(big.Int).Sub(curveN, s)
		recoveryID = 1 - recoveryID
	}
	tx.R, tx.S = r, s
	tx.V = big.NewInt(int64(27 + recoveryID))

	sender, err := tx.Sender()
	if err != nil {
		t.Fatalf("sender: %v", err)
	}
	if want := addressOf(d); sender != want {
		t.Fatalf("sender = %s, want %s", sender.Hex(), want.Hex())
	}

	// The same transaction with a chain id is a different payload: that is the
	// replay protection EIP-155 added.
	withChain := *tx
	withChain.ChainID = big.NewInt(1)
	if hex.EncodeToString(withChain.SigningHash()) == hex.EncodeToString(hash) {
		t.Fatal("the pre-EIP-155 and EIP-155 payloads hashed the same")
	}
}

func TestMaxCost(t *testing.T) {
	// A legacy transaction pays at most its gas limit times its gas price, plus
	// what it carries.
	legacyRaw, _ := hex.DecodeString(legacyTransactionHex)
	legacy, err := DecodeTransaction(legacyRaw)
	if err != nil {
		t.Fatal(err)
	}
	want := new(big.Int).Mul(new(big.Int).SetUint64(legacy.Gas), legacy.GasPrice)
	want.Add(want, legacy.Value)
	if got := legacy.MaxCost(); got.Cmp(want) != 0 {
		t.Fatalf("legacy max cost = %s, want %s", got, want)
	}

	// A type 2 transaction's ceiling is its fee cap, not its tip: the sender has
	// to be able to cover the worst case.
	typedRaw, _ := hex.DecodeString(typedTransactionHex)
	typed, err := DecodeTransaction(typedRaw)
	if err != nil {
		t.Fatal(err)
	}
	ceiling := new(big.Int).Mul(new(big.Int).SetUint64(typed.Gas), typed.MaxFeePerGas)
	ceiling.Add(ceiling, typed.Value)
	if got := typed.MaxCost(); got.Cmp(ceiling) != 0 {
		t.Fatalf("type 2 max cost = %s, want %s", got, ceiling)
	}
	// And the ceiling is at least what it actually paid, which is the property
	// that makes it a ceiling.
	paid := new(big.Int).Mul(new(big.Int).SetUint64(typed.Gas), typed.EffectiveGasPrice(big.NewInt(0)))
	if paid.Cmp(typed.MaxCost()) > 0 {
		t.Fatalf("the actual cost %s exceeds the ceiling %s", paid, typed.MaxCost())
	}
}
