package evm

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// vector is one entry in a file written in the ethereum/tests VMTests shape:
// the code to run, the input it sees, the gas it is given, and the output,
// gas and storage that must come back. Only the fields this interpreter can
// honour are read; the README says which parts of the format are not covered.
type vector struct {
	Exec struct {
		Code  string `json:"code"`
		Data  string `json:"data"`
		Gas   string `json:"gas"`
		Value string `json:"value"`
	} `json:"exec"`
	Out  string `json:"out"`
	Gas  string `json:"gas"`
	// World is optional: accounts the case can call into, keyed by address.
	World map[string]struct {
		Code string `json:"code"`
	} `json:"world"`
	Post struct {
		Storage map[string]string `json:"storage"`
	} `json:"post"`
}

func parseHex(t *testing.T, field, value string) []byte {
	t.Helper()
	text := strings.TrimPrefix(strings.TrimPrefix(value, "0x"), "0X")
	if text == "" {
		return nil
	}
	raw, err := hex.DecodeString(text)
	if err != nil {
		t.Fatalf("%s %q is not hex: %v", field, value, err)
	}
	return raw
}

func TestVectorFiles(t *testing.T) {
	files, err := filepath.Glob("../tests/vectors/vm/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no vector files found: %v", err)
	}
	ran := 0
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("reading %s: %v", file, err)
		}
		var cases map[string]vector
		if err := json.Unmarshal(raw, &cases); err != nil {
			t.Fatalf("parsing %s: %v", file, err)
		}
		names := make([]string, 0, len(cases))
		for name := range cases {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			tc := cases[name]
			ran++
			t.Run(filepath.Base(file)+"/"+name, func(t *testing.T) {
				gas, ok := new(big.Int).SetString(strings.TrimPrefix(tc.Exec.Gas, "0x"), 16)
				if !ok {
					t.Fatalf("gas %q is not hex", tc.Exec.Gas)
				}
				value, ok := new(big.Int).SetString(strings.TrimPrefix(tc.Exec.Value, "0x"), 16)
				if !ok && tc.Exec.Value != "" {
					t.Fatalf("value %q is not hex", tc.Exec.Value)
				}
				world := NewWorld()
				for addressHex, account := range tc.World {
					raw := parseHex(t, "world address", addressHex)
					if len(raw) != 20 {
						t.Fatalf("world address %q is not 20 bytes", addressHex)
					}
					var address Address
					copy(address[:], raw)
					world.SetCode(address, parseHex(t, "world code for "+addressHex, account.Code))
				}
				res := Execute(Config{
					Code:     parseHex(t, "code", tc.Exec.Code),
					Calldata: parseHex(t, "data", tc.Exec.Data),
					Gas:      gas.Uint64(),
					Value:    value,
					World:    world,
				})
				if res.Err != nil {
					t.Fatalf("execution failed: %v", res.Err)
				}
				wantOut := parseHex(t, "out", tc.Out)
				if hex.EncodeToString(res.Return) != hex.EncodeToString(wantOut) {
					t.Fatalf("out = %x, want %x", res.Return, wantOut)
				}
				wantGas, ok := new(big.Int).SetString(strings.TrimPrefix(tc.Gas, "0x"), 16)
				if !ok {
					t.Fatalf("expected gas %q is not hex", tc.Gas)
				}
				if new(big.Int).SetUint64(res.GasUsed).Cmp(wantGas) != 0 {
					t.Fatalf("gas used = %d, want %s", res.GasUsed, wantGas)
				}
				if len(tc.Post.Storage) != len(res.Storage) {
					t.Fatalf("storage has %d slots, want %d", len(res.Storage), len(tc.Post.Storage))
				}
				for slotHex, wantHex := range tc.Post.Storage {
					slot, ok := new(big.Int).SetString(strings.TrimPrefix(slotHex, "0x"), 16)
					if !ok {
						t.Fatalf("slot %q is not hex", slotHex)
					}
					got, present := res.Storage[keyFromWord(slot)]
					if !present {
						t.Fatalf("slot %s was not written", slotHex)
					}
					want, ok := new(big.Int).SetString(strings.TrimPrefix(wantHex, "0x"), 16)
					if !ok {
						t.Fatalf("storage value %q is not hex", wantHex)
					}
					if got.Cmp(want) != 0 {
						t.Fatalf("slot %s = %v, want %v", slotHex, got, want)
					}
				}
			})
		}
	}
	if ran < 10 {
		t.Fatalf("only %d vector cases ran; the suite is meant to be bigger", ran)
	}
}
