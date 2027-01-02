package evm

import "math/big"

// alt_bn128, the curve the ecadd and ecmul precompiles work on. It is a second
// curve next to secp256k1, with a different job: secp256k1 signs, alt_bn128
// proves. The pairing checks that zero-knowledge verifiers run are built on this
// group, which is why two precompiles exist just for point arithmetic on it.
//
// The parameters are EIP-196's: the field modulus, the group order and the curve
// y^2 = x^3 + 3. A point is affine and carries an explicit infinity flag, since
// the input format encodes infinity as (0, 0) and (0, 0) is not on the curve.

var (
	bn254Field, _ = new(big.Int).SetString("21888242871839275222246405745257275088696311157297823662689037894645226208583", 10)
	bn254Order, _ = new(big.Int).SetString("21888242871839275222246405745257275088548364400416034343698204186575808495617", 10)
	bn254Three    = big.NewInt(3)
)

// bn254Point is a point on the curve, or the point at infinity.
type bn254Point struct {
	x, y *big.Int
	inf  bool
}

func bn254Infinity() bn254Point { return bn254Point{inf: true} }

// bn254Generator is the point every scalar multiple in the tests starts from.
func bn254Generator() bn254Point {
	return bn254Point{x: big.NewInt(1), y: big.NewInt(2)}
}

// bn254Mod reduces v into the field.
func bn254Mod(v *big.Int) *big.Int {
	out := new(big.Int).Mod(v, bn254Field)
	if out.Sign() < 0 {
		out.Add(out, bn254Field)
	}
	return out
}

// bn254OnCurve reports whether the point satisfies y^2 = x^3 + 3. Infinity is on
// the curve by definition.
func bn254OnCurve(p bn254Point) bool {
	if p.inf {
		return true
	}
	if p.x.Sign() < 0 || p.x.Cmp(bn254Field) >= 0 || p.y.Sign() < 0 || p.y.Cmp(bn254Field) >= 0 {
		return false
	}
	lhs := bn254Mod(new(big.Int).Mul(p.y, p.y))
	rhs := bn254Mod(new(big.Int).Add(new(big.Int).Exp(p.x, bn254Three, bn254Field), bn254Three))
	return lhs.Cmp(rhs) == 0
}

// bn254Double returns 2p. The curve has a = 0, so the tangent slope is 3x^2/2y.
func bn254Double(p bn254Point) bn254Point {
	if p.inf || p.y.Sign() == 0 {
		return bn254Infinity()
	}
	numerator := new(big.Int).Mul(p.x, p.x)
	numerator.Mul(numerator, bn254Three)
	denominator := new(big.Int).Lsh(p.y, 1)
	denominator.ModInverse(bn254Mod(denominator), bn254Field)
	if denominator == nil {
		return bn254Infinity()
	}
	slope := bn254Mod(new(big.Int).Mul(numerator, denominator))
	x := bn254Mod(new(big.Int).Sub(new(big.Int).Mul(slope, slope), new(big.Int).Lsh(p.x, 1)))
	y := bn254Mod(new(big.Int).Sub(new(big.Int).Mul(slope, new(big.Int).Sub(p.x, x)), p.y))
	return bn254Point{x: x, y: y}
}

// bn254Add returns p + q.
func bn254Add(p, q bn254Point) bn254Point {
	if p.inf {
		return q
	}
	if q.inf {
		return p
	}
	if p.x.Cmp(q.x) == 0 {
		if bn254Mod(new(big.Int).Add(p.y, q.y)).Sign() == 0 {
			return bn254Infinity()
		}
		return bn254Double(p)
	}
	slope := new(big.Int).Sub(q.y, p.y)
	denominator := bn254Mod(new(big.Int).Sub(q.x, p.x))
	denominator.ModInverse(denominator, bn254Field)
	if denominator == nil {
		return bn254Infinity()
	}
	slope = bn254Mod(new(big.Int).Mul(slope, denominator))
	x := bn254Mod(new(big.Int).Sub(new(big.Int).Sub(new(big.Int).Mul(slope, slope), p.x), q.x))
	y := bn254Mod(new(big.Int).Sub(new(big.Int).Mul(slope, new(big.Int).Sub(p.x, x)), p.y))
	return bn254Point{x: x, y: y}
}

// bn254ScalarMul returns k*p, with k reduced into the group order first.
func bn254ScalarMul(k *big.Int, p bn254Point) bn254Point {
	if p.inf || k.Sign() == 0 {
		return bn254Infinity()
	}
	k = new(big.Int).Mod(k, bn254Order)
	result := bn254Infinity()
	addend := p
	for i := 0; i < k.BitLen(); i++ {
		if k.Bit(i) == 1 {
			result = bn254Add(result, addend)
		}
		addend = bn254Double(addend)
	}
	return result
}

// bn254DecodePoint reads a point from 64 bytes: x then y, each big-endian, with
// (0, 0) meaning infinity. A point that is not on the curve is an error rather
// than something to compute with.
func bn254DecodePoint(data []byte) (bn254Point, error) {
	if len(data) != 64 {
		return bn254Point{}, ErrPrecompileInput
	}
	x := new(big.Int).SetBytes(data[0:32])
	y := new(big.Int).SetBytes(data[32:64])
	if x.Sign() == 0 && y.Sign() == 0 {
		return bn254Infinity(), nil
	}
	if x.Cmp(bn254Field) >= 0 || y.Cmp(bn254Field) >= 0 {
		return bn254Point{}, ErrPrecompileInput
	}
	point := bn254Point{x: x, y: y}
	if !bn254OnCurve(point) {
		return bn254Point{}, ErrPrecompileInput
	}
	return point, nil
}

// encode writes a point as 64 bytes, with infinity as (0, 0).
func (p bn254Point) encode() []byte {
	out := make([]byte, 64)
	if p.inf {
		return out
	}
	p.x.FillBytes(out[0:32])
	p.y.FillBytes(out[32:64])
	return out
}

// bn254Ecadd is the 0x06 precompile: the sum of two points.
func bn254Ecadd(input []byte) ([]byte, error) {
	if len(input) != 128 {
		return nil, ErrPrecompileInput
	}
	first, err := bn254DecodePoint(input[0:64])
	if err != nil {
		return nil, err
	}
	second, err := bn254DecodePoint(input[64:128])
	if err != nil {
		return nil, err
	}
	return bn254Add(first, second).encode(), nil
}

// bn254Ecmul is the 0x07 precompile: a point times a scalar. The scalar is a
// 32-byte number and is reduced modulo the group order, which is what mainnet
// does with one that is larger.
func bn254Ecmul(input []byte) ([]byte, error) {
	if len(input) != 96 {
		return nil, ErrPrecompileInput
	}
	point, err := bn254DecodePoint(input[0:64])
	if err != nil {
		return nil, err
	}
	scalar := new(big.Int).SetBytes(input[64:96])
	return bn254ScalarMul(scalar, point).encode(), nil
}
