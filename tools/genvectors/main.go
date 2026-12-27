// Command genvectors rewrites the gas field of the checked-in vector files by
// running them through this interpreter.
//
// It exists because the gas figures in these files are this interpreter's own
// accounting, not mainnet's: they pin the schedule so a change that makes
// execution cheaper or dearer shows up as a test failure. The output and
// storage fields are the semantics and are written by hand.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/yashrajpge/evm-interp/evm"
)

type vector struct {
	Exec struct {
		Code  string `json:"code"`
		Data  string `json:"data"`
		Gas   string `json:"gas"`
		Value string `json:"value"`
	} `json:"exec"`
	Out  string `json:"out"`
	Gas  string `json:"gas"`
	// World is carried through untouched: the tool rewrites gas, not the case.
	World map[string]struct {
		Code string `json:"code"`
	} `json:"world,omitempty"`
	Post struct {
		Storage map[string]string `json:"storage"`
	} `json:"post"`
}

func bytesOf(text string) []byte {
	raw, err := hex.DecodeString(strings.TrimPrefix(text, "0x"))
	if err != nil {
		panic(err)
	}
	return raw
}

func main() {
	files, _ := filepath.Glob("tests/vectors/vm/*.json")
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			panic(err)
		}
		var cases map[string]vector
		if err := json.Unmarshal(raw, &cases); err != nil {
			panic(err)
		}
		names := make([]string, 0, len(cases))
		for name := range cases {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			tc := cases[name]
			gas, _ := new(big.Int).SetString(strings.TrimPrefix(tc.Exec.Gas, "0x"), 16)
			value, _ := new(big.Int).SetString(strings.TrimPrefix(tc.Exec.Value, "0x"), 16)
			world := evm.NewWorld()
			for addressHex, account := range tc.World {
				raw := bytesOf(addressHex)
				if len(raw) != 20 {
					panic(fmt.Sprintf("%s: world address %q is not 20 bytes", name, addressHex))
				}
				var address evm.Address
				copy(address[:], raw)
				world.SetCode(address, bytesOf(account.Code))
			}
			res := evm.Execute(evm.Config{
				Code:     bytesOf(tc.Exec.Code),
				Calldata: bytesOf(tc.Exec.Data),
				Gas:      gas.Uint64(),
				Value:    value,
				World:    world,
			})
			if res.Err != nil {
				panic(fmt.Sprintf("%s: %v", name, res.Err))
			}
			tc.Gas = fmt.Sprintf("0x%x", res.GasUsed)
			cases[name] = tc
		}
		encoded, err := json.MarshalIndent(cases, "", " ")
		if err != nil {
			panic(err)
		}
		if err := os.WriteFile(file, append(encoded, '\n'), 0o644); err != nil {
			panic(err)
		}
		fmt.Printf("rewrote %s (%d cases)\n", file, len(cases))
	}
}
