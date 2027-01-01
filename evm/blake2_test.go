package evm

import (
	"encoding/hex"
	"testing"
)

// The test vectors from EIP-152 itself. Vectors 0 to 3 are the malformed inputs
// the precompile has to refuse; 4 to 7 are real compressions. Vector 8 asks for
// 0xffffffff rounds, which no gas limit can pay for, so it is checked through the
// gas charge rather than run: see TestBlake2fGasIsOnePerRound.
const (
	blake2fVector4In  = "0000000048c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b61626300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000001"
	blake2fVector4Out = "08c9bcf367e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d282e6ad7f520e511f6c3e2b8c68059b9442be0454267ce079217e1319cde05b"
	blake2fVector5In  = "0000000c48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b61626300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000001"
	blake2fVector5Out = "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
	blake2fVector6In  = "0000000c48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b61626300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000000"
	blake2fVector6Out = "75ab69d3190a562c51aef8d88f1c2775876944407270c42c9844252c26d2875298743e7f6d5ea2f2d3e8d226039cd31b4e426ac4f2d3d666a610c2116fde4735"
	blake2fVector7In  = "0000000148c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b61626300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000001"
	blake2fVector7Out = "b63a380cb2897d521994a85234ee2c181b5f844d2c624c002677e9703449d2fba551b3a8333bcdf5f2f7e08993d53923de3d64fcc68c034e717b9293fed7a421"
	blake2fVector8In  = "ffffffff48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b61626300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000001"
)

func TestBlake2fMatchesTheEIP152Vectors(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"zero rounds", blake2fVector4In, blake2fVector4Out},
		{"twelve rounds, final block", blake2fVector5In, blake2fVector5Out},
		{"twelve rounds, not final", blake2fVector6In, blake2fVector6Out},
		{"one round", blake2fVector7In, blake2fVector7Out},
	}
	for _, c := range cases {
		input, err := hex.DecodeString(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		out, err := blake2f(input)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := hex.EncodeToString(out); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestBlake2fRejectsMalformedInput(t *testing.T) {
	// Vectors 0 to 3: three wrong lengths and one bad flag.
	short := blake2fVector4In[:len(blake2fVector4In)-2]
	badFlag := blake2fVector4In[:len(blake2fVector4In)-2] + "02"
	for _, c := range []struct{ name, in string }{
		{"empty", ""},
		{"one byte short", short},
		{"flag of 2", badFlag},
	} {
		input, err := hex.DecodeString(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if _, err := blake2f(input); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
}

func TestBlake2fGasIsOnePerRound(t *testing.T) {
	// Vector 8 asks for 0xffffffff rounds. Its gas charge is that number, which
	// no block can pay, so the call fails with out of gas rather than running.
	input, err := hex.DecodeString(blake2fVector8In)
	if err != nil {
		t.Fatal(err)
	}
	if got := precompileGas(9, input); got != 0xffffffff {
		t.Fatalf("gas for 0xffffffff rounds = %d", got)
	}
	if _, err := runPrecompile(9, input, 100000); err != ErrPrecompileOutOfGas {
		t.Fatalf("running it with 100000 gas returned %v, want out of gas", err)
	}
	// Twelve rounds cost twelve.
	twelve, err := hex.DecodeString(blake2fVector5In)
	if err != nil {
		t.Fatal(err)
	}
	if got := precompileGas(9, twelve); got != 12 {
		t.Fatalf("gas for twelve rounds = %d, want 12", got)
	}
}

func TestBlake2fThroughACall(t *testing.T) {
	// The precompile has to work through CALL, not just as a function: the input
	// goes in memory, the 64-byte result comes back out.
	input, err := hex.DecodeString(blake2fVector5In)
	if err != nil {
		t.Fatal(err)
	}
	want, err := hex.DecodeString(blake2fVector5Out)
	if err != nil {
		t.Fatal(err)
	}

	program := []byte{
		0x61, 0x00, 0xd5, // PUSH2 213: input size
		0x60, 0x00, // PUSH1 0: offset in code, patched below
		0x60, 0x00, // PUSH1 0: destination in memory
		0x39,       // CODECOPY
		0x60, 0x40, // out size 64
		0x60, 0x00, // out offset 0
		0x61, 0x00, 0xd5, // in size 213
		0x60, 0x00, // in offset 0
		0x60, 0x00, // value
		0x60, 0x09, // address 0x09
		0x62, 0x01, 0x00, 0x00, // gas 65536
		0xf1,                         // CALL
		0x50,                         // POP the flag
		0x60, 0x40, 0x60, 0x00, 0xf3, // RETURN(0, 64)
	}
	codeOffset := len(program)
	program = append(program, input...)
	program[4] = byte(codeOffset)

	res := Execute(Config{Code: program, Gas: 200000})
	if res.Err != nil {
		t.Fatalf("error: %v", res.Err)
	}
	if len(res.Return) != 64 {
		t.Fatalf("returned %d bytes, want 64", len(res.Return))
	}
	for i := range want {
		if res.Return[i] != want[i] {
			t.Fatalf("byte %d = %#x, want %#x", i, res.Return[i], want[i])
		}
	}
}
