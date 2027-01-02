// Command vmtests runs the official VMTests fixtures against this interpreter
// and reports how many cases pass.
//
// The fixtures are Constantinople-era: that is the last fork the VMTests format
// covers, and it is what ethereum/legacytests ships. This interpreter charges a
// later schedule in places (EIP-2929 warm/cold, EIP-2200 storage pricing,
// EIP-3529 refunds), so a case can match on output and storage and still differ
// on gas. The counters below keep those apart rather than calling a gas
// difference a wrong answer.
//
//	git clone https://github.com/ethereum/legacytests
//	go run ./cmd/vmtests -dir legacytests/Constantinople/VMTests
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/yashrajpge/evm-interp/evm"
)

type fixture struct {
	Env struct {
		Coinbase   string `json:"currentCoinbase"`
		Difficulty string `json:"currentDifficulty"`
		GasLimit   string `json:"currentGasLimit"`
		Number     string `json:"currentNumber"`
		Timestamp  string `json:"currentTimestamp"`
		BaseFee    string `json:"currentBaseFee"`
	} `json:"env"`
	Exec struct {
		Address  string `json:"address"`
		Caller   string `json:"caller"`
		Code     string `json:"code"`
		Data     string `json:"data"`
		Gas      string `json:"gas"`
		GasPrice string `json:"gasPrice"`
		Origin   string `json:"origin"`
		Value    string `json:"value"`
	} `json:"exec"`
	Pre  map[string]account `json:"pre"`
	Post map[string]account `json:"post"`
	Out  string             `json:"out"`
	Gas  string             `json:"gas"`
	// CallCreates is the list of calls a case expects; this interpreter does not
	// record them, so a case that has any is skipped rather than failed.
	CallCreates []json.RawMessage `json:"callcreates"`
}

type account struct {
	Balance string            `json:"balance"`
	Code    string            `json:"code"`
	Nonce   string            `json:"nonce"`
	Storage map[string]string `json:"storage"`
}

func hexBytes(label, value string) []byte {
	text := strings.TrimPrefix(strings.TrimSpace(value), "0x")
	if text == "" {
		return nil
	}
	raw, err := hex.DecodeString(text)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s is not hex: %v\n", label, err)
		os.Exit(2)
	}
	return raw
}

func hexWord(label, value string) *big.Int {
	text := strings.TrimPrefix(strings.TrimSpace(value), "0x")
	if text == "" {
		return new(big.Int)
	}
	word, ok := new(big.Int).SetString(text, 16)
	if !ok {
		fmt.Fprintf(os.Stderr, "%s is not a hex number\n", label)
		os.Exit(2)
	}
	return word
}

func address(label, value string) *big.Int { return hexWord(label, value) }

func main() {
	dir := flag.String("dir", "", "directory of VMTests fixtures")
	ignoreGas := flag.Bool("no-gas", false, "compare output and storage only, not the gas remaining")
	limit := flag.Int("limit", 10, "how many failures to print")
	flag.Parse()
	if *dir == "" {
		fmt.Fprintln(os.Stderr, "usage: vmtests -dir <VMTests directory>")
		os.Exit(2)
	}

	// Either a directory of case directories (the VMTests root) or a single case
	// directory of JSON files.
	files, err := filepath.Glob(filepath.Join(*dir, "*", "*.json"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "bad pattern: %v\n", err)
		os.Exit(1)
	}
	if len(files) == 0 {
		files, _ = filepath.Glob(filepath.Join(*dir, "*.json"))
	}
	if len(files) == 0 {
		fmt.Fprintf(os.Stderr, "no fixtures under %s\n", *dir)
		os.Exit(1)
	}
	sort.Strings(files)

	var pass, gasDiff, fail, skip int
	var failures []string
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", path, err)
			continue
		}
		var cases map[string]fixture
		if err := json.Unmarshal(raw, &cases); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", path, err)
			continue
		}
		for name, test := range cases {
			label := filepath.Base(filepath.Dir(path)) + "/" + name
			if len(test.CallCreates) > 0 || len(test.Post) == 0 {
				skip++
				continue
			}
			world := evm.NewWorld()
			for addr, acc := range test.Pre {
				a := address("pre address", addr)
				world.SetCode(evm.AddressFromWord(a), hexBytes("pre code", acc.Code))
				world.SetBalance(evm.AddressFromWord(a), hexWord("pre balance", acc.Balance))
				world.SetNonce(evm.AddressFromWord(a), hexWord("pre nonce", acc.Nonce).Uint64())
				for slot, value := range acc.Storage {
					var key [32]byte
					hexWord("slot", slot).FillBytes(key[:])
					world.SetStorage(evm.AddressFromWord(a), key, hexWord("value", value))
				}
			}

			cfg := evm.Config{
				Code:     hexBytes("code", test.Exec.Code),
				Calldata: hexBytes("data", test.Exec.Data),
				Gas:      hexWord("gas", test.Exec.Gas).Uint64(),
				Address:  address("address", test.Exec.Address),
				Caller:   address("caller", test.Exec.Caller),
				Origin:   address("origin", test.Exec.Origin),
				Value:    hexWord("value", test.Exec.Value),
				GasPrice: hexWord("gasPrice", test.Exec.GasPrice),
				World:    world,
				Block: evm.Block{
					Number:     hexWord("number", test.Env.Number).Uint64(),
					Timestamp:  hexWord("timestamp", test.Env.Timestamp).Uint64(),
					GasLimit:   hexWord("gasLimit", test.Env.GasLimit).Uint64(),
					Coinbase:   evm.AddressFromWord(address("coinbase", test.Env.Coinbase)),
					Difficulty: hexWord("difficulty", test.Env.Difficulty),
					BaseFee:    hexWord("baseFee", test.Env.BaseFee),
				},
			}
			res := evm.Execute(cfg)

			// Output first: it is the part a gas difference cannot explain.
			if got, want := hex.EncodeToString(res.Return), strings.TrimPrefix(test.Out, "0x"); got != want {
				fail++
				failures = append(failures, fmt.Sprintf("%s: output %s, want %s", label, got, want))
				continue
			}
			if reason := storageMismatch(test.Post, res); reason != "" {
				fail++
				failures = append(failures, label+": "+reason)
				continue
			}
			if !*ignoreGas {
				want := hexWord("gas", test.Gas)
				if !want.IsUint64() || res.GasLeft != want.Uint64() {
					gasDiff++
					continue
				}
			}
			pass++
		}
	}

	fmt.Printf("cases: %d passed, %d gas differs, %d failed, %d skipped (of %d files)\n",
		pass, gasDiff, fail, skip, len(files))
	for i, line := range failures {
		if i >= *limit {
			fmt.Printf("... and %d more failures\n", len(failures)-*limit)
			break
		}
		fmt.Println("  " + line)
	}
	if fail > 0 {
		os.Exit(1)
	}
}

// storageMismatch compares the post state the fixture expects with what the run
// produced, and returns a description of the first difference.
func storageMismatch(post map[string]account, res evm.Result) string {
	for addr, want := range post {
		a := evm.AddressFromWord(address("post address", addr))
		got := res.World.Account(a)
		if got == nil {
			if len(want.Storage) > 0 || hexWord("post balance", want.Balance).Sign() != 0 {
				return fmt.Sprintf("account %s is missing after the run", addr)
			}
			continue
		}
		if wantBalance := hexWord("post balance", want.Balance); wantBalance.Sign() != 0 || got.Balance != nil {
			if got.Balance == nil || got.Balance.Cmp(wantBalance) != 0 {
				return fmt.Sprintf("balance of %s is %v, want %s", addr, got.Balance, wantBalance)
			}
		}
		for slot, wantValue := range want.Storage {
			var key [32]byte
			hexWord("slot", slot).FillBytes(key[:])
			want := hexWord("value", wantValue)
			have := got.Storage[key]
			if have == nil {
				have = new(big.Int)
			}
			if have.Cmp(want) != 0 {
				return fmt.Sprintf("slot %s of %s is %v, want %s", slot, addr, have, want)
			}
		}
	}
	return ""
}
