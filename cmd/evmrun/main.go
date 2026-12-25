// Command evmrun executes bytecode and prints what came back, so a contract can
// be poked at without writing Go.
//
// The state is a JSON world: an object keyed by address, each value with code
// and balance in hex. Only what the interpreter supports is modelled, and the
// README says what that is.
//
//	evmrun -code 600260030160005260206000f3
//	evmrun -code-file runtime.hex -data 0xa9059cbb... -gas 100000 -json
//	evmrun -code-file runtime.hex -world world.json -address 0xaa
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"

	"github.com/yashrajpge/evm-interp/evm"
)

type accountJSON struct {
	Code    string            `json:"code"`
	Balance string            `json:"balance"`
	Storage map[string]string `json:"storage"`
}

func mustHex(label, value string) []byte {
	text := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(value), "0x"), "0X")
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

func mustWord(label, value string) *big.Int {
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

func loadWorld(path string) (*evm.World, error) {
	world := evm.NewWorld()
	if path == "" {
		return world, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var accounts map[string]accountJSON
	if err := json.Unmarshal(raw, &accounts); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for addressHex, account := range accounts {
		addressBytes := mustHex("address "+addressHex, addressHex)
		if len(addressBytes) != 20 {
			return nil, fmt.Errorf("address %q is not 20 bytes", addressHex)
		}
		var address evm.Address
		copy(address[:], addressBytes)
		world.SetCode(address, mustHex("code for "+addressHex, account.Code))
		if account.Balance != "" {
			world.SetBalance(address, mustWord("balance for "+addressHex, account.Balance))
		}
		for slotHex, valueHex := range account.Storage {
			slotWord := mustWord("slot "+slotHex, slotHex)
			var slot [32]byte
			slotWord.FillBytes(slot[:])
			world.SetStorage(address, slot, mustWord("value of slot "+slotHex, valueHex))
		}
	}
	return world, nil
}

func main() {
	codeHex := flag.String("code", "", "bytecode as hex")
	codeFile := flag.String("code-file", "", "file holding bytecode as hex")
	dataHex := flag.String("data", "", "calldata as hex")
	gas := flag.Uint64("gas", 1_000_000, "gas to give the call")
	valueHex := flag.String("value", "0x0", "call value")
	addressHex := flag.String("address", "", "address the code runs as (20 bytes hex)")
	worldPath := flag.String("world", "", "JSON world of accounts")
	asJSON := flag.Bool("json", false, "print one JSON object instead of a summary")
	flag.Parse()

	if (*codeHex == "") == (*codeFile == "") {
		fmt.Fprintln(os.Stderr, "give exactly one of -code or -code-file")
		flag.Usage()
		os.Exit(2)
	}
	if *codeFile != "" {
		raw, err := os.ReadFile(*codeFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "reading %s: %v\n", *codeFile, err)
			os.Exit(2)
		}
		*codeHex = string(raw)
	}
	world, err := loadWorld(*worldPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(2)
	}

	cfg := evm.Config{
		Code:     mustHex("code", *codeHex),
		Calldata: mustHex("data", *dataHex),
		Gas:      *gas,
		Value:    mustWord("value", *valueHex),
		World:    world,
	}
	if *addressHex != "" {
		addressBytes := mustHex("address", *addressHex)
		if len(addressBytes) != 20 {
			fmt.Fprintln(os.Stderr, "address must be 20 bytes of hex")
			os.Exit(2)
		}
		cfg.Address = new(big.Int).SetBytes(addressBytes)
	}

	res := evm.Execute(cfg)

	storage := map[string]string{}
	for slot, slotValue := range res.Storage {
		storage["0x"+hex.EncodeToString(slot[:])] = "0x" + slotValue.Text(16)
	}
	logs := make([]map[string]any, 0, len(res.Logs))
	for _, entry := range res.Logs {
		topics := make([]string, 0, len(entry.Topics))
		for _, topic := range entry.Topics {
			topics = append(topics, "0x"+topic.Text(16))
		}
		logs = append(logs, map[string]any{
			"address": entry.Address.Hex(),
			"topics":  topics,
			"data":    "0x" + hex.EncodeToString(entry.Data),
		})
	}

	errText := ""
	if res.Err != nil {
		errText = res.Err.Error()
	}

	if *asJSON {
		payload := map[string]any{
			"return":   "0x" + hex.EncodeToString(res.Return),
			"gasUsed":  res.GasUsed,
			"gasLeft":  res.GasLeft,
			"steps":    res.Steps,
			"reverted": res.Reverted,
			"error":    errText,
			"storage":  storage,
			"logs":     logs,
		}
		encoded, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "encoding the result: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(string(encoded))
		if res.Err != nil {
			os.Exit(1)
		}
		return
	}

	fmt.Printf("return  0x%s\n", hex.EncodeToString(res.Return))
	fmt.Printf("gas     %d used, %d left, %d steps\n", res.GasUsed, res.GasLeft, res.Steps)
	if res.Reverted {
		fmt.Println("reverted")
	}
	if errText != "" {
		fmt.Printf("error   %s\n", errText)
	}
	if len(storage) > 0 {
		fmt.Println("storage")
		for slot, slotValue := range storage {
			fmt.Printf("  %s = %s\n", slot, slotValue)
		}
	}
	if len(logs) > 0 {
		fmt.Printf("logs    %d\n", len(logs))
	}
	if res.Err != nil {
		os.Exit(1)
	}
}
