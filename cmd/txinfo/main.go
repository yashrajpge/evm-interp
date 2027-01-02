// Command txinfo decodes a raw Ethereum transaction and prints who signed it.
//
// It exists because the interpreter has an ecrecover precompile and a
// transaction decoder, and this is the shortest way to see both work on real
// bytes:
//
//	txinfo 0x02f90193...
//
// The hash and the sender it prints can be checked against any block explorer.
package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/yashrajpge/evm-interp/evm"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: txinfo <raw transaction hex>")
		os.Exit(2)
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(os.Args[1]), "0x"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "not hex: %v\n", err)
		os.Exit(2)
	}
	tx, err := evm.DecodeTransaction(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "not a transaction: %v\n", err)
		os.Exit(1)
	}
	to := "contract creation"
	if tx.To != nil {
		to = tx.To.Hex()
	}
	fmt.Printf("type    %d\n", tx.Type)
	fmt.Printf("hash    0x%x\n", tx.Hash())
	fmt.Printf("nonce   %d\n", tx.Nonce)
	fmt.Printf("to      %s\n", to)
	fmt.Printf("value   %s\n", tx.Value)
	fmt.Printf("data    %d bytes\n", len(tx.Data))
	if tx.ChainID != nil {
		fmt.Printf("chain   %s\n", tx.ChainID)
	}
	fmt.Printf("gas     %d limit, %d intrinsic\n", tx.Gas, tx.IntrinsicGas())
	if tx.Type == 2 {
		fmt.Printf("fees    tip %s, cap %s\n", tx.MaxPriorityFeePerGas, tx.MaxFeePerGas)
	} else {
		fmt.Printf("fees    price %s\n", tx.GasPrice)
	}
	fmt.Printf("maxcost %s\n", tx.MaxCost())
	if len(tx.AccessList) > 0 {
		fmt.Printf("access  %d entries\n", len(tx.AccessList))
		for _, tuple := range tx.AccessList {
			fmt.Printf("        %s with %d keys\n", tuple.Address.Hex(), len(tuple.StorageKeys))
		}
	}
	sender, err := tx.Sender()
	if err != nil {
		fmt.Fprintf(os.Stderr, "sender: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("sender  %s\n", sender.Hex())
}
