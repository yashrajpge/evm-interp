package evm

import "math/big"

// secp256k1, the curve Ethereum signs with, and public-key recovery from a
// signature. This is the arithmetic ecrecover needs: point addition, doubling
// and scalar multiplication in affine coordinates with a modular inverse per
// step.
//
// It is not constant time and it is not a signing library. Nothing here touches
// a private key except in the tests, which sign to produce something to recover.
// For verification, constant time does not matter: the signature and the public
// key are both public.

var (
	curveP, _  = new(big.Int).SetString("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16)
	curveN, _  = new(big.Int).SetString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
	curveGx, _ = new(big.Int).SetString("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", 16)
	curveGy, _ = new(big.Int).SetString("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8", 16)
)

// curveHalfN is half the curve order, rounded down: the largest s EIP-2 allows.
var curveHalfN = new(big.Int).Rsh(curveN, 1)

// point is an affine point on the curve. infinity is the point at infinity,
// which is what a scalar multiple of zero is.
type point struct {
	x, y *big.Int
	inf  bool
}

func infinity() point { return point{inf: true} }

func generator() point {
	return point{x: new(big.Int).Set(curveGx), y: new(big.Int).Set(curveGy)}
}

func (p point) equal(q point) bool {
	if p.inf || q.inf {
		return p.inf == q.inf
	}
	return p.x.Cmp(q.x) == 0 && p.y.Cmp(q.y) == 0
}

func modP(v *big.Int) *big.Int {
	out := new(big.Int).Mod(v, curveP)
	if out.Sign() < 0 {
		out.Add(out, curveP)
	}
	return out
}

// double returns 2p.
func double(p point) point {
	if p.inf || p.y.Sign() == 0 {
		return infinity()
	}
	// lambda = 3x^2 / 2y
	numerator := new(big.Int).Mul(p.x, p.x)
	numerator.Mul(numerator, big.NewInt(3))
	denominator := new(big.Int).Lsh(p.y, 1)
	denominator.ModInverse(modP(denominator), curveP)
	if denominator == nil {
		return infinity()
	}
	lambda := modP(new(big.Int).Mul(numerator, denominator))
	x := modP(new(big.Int).Sub(new(big.Int).Mul(lambda, lambda), new(big.Int).Lsh(p.x, 1)))
	y := modP(new(big.Int).Sub(new(big.Int).Mul(lambda, new(big.Int).Sub(p.x, x)), p.y))
	return point{x: x, y: y}
}

// add returns p+q.
func add(p, q point) point {
	if p.inf {
		return q
	}
	if q.inf {
		return p
	}
	if p.x.Cmp(q.x) == 0 {
		if p.y.Cmp(q.y) != 0 {
			return infinity()
		}
		return double(p)
	}
	// lambda = (qy - py) / (qx - px)
	numerator := modP(new(big.Int).Sub(q.y, p.y))
	denominator := modP(new(big.Int).Sub(q.x, p.x))
	inverse := new(big.Int).ModInverse(denominator, curveP)
	if inverse == nil {
		return infinity()
	}
	lambda := modP(new(big.Int).Mul(numerator, inverse))
	x := modP(new(big.Int).Sub(new(big.Int).Sub(new(big.Int).Mul(lambda, lambda), p.x), q.x))
	y := modP(new(big.Int).Sub(new(big.Int).Mul(lambda, new(big.Int).Sub(p.x, x)), p.y))
	return point{x: x, y: y}
}

// scalarMult returns k*p by double and add, reading k from its high bit down.
func scalarMult(k *big.Int, p point) point {
	result := infinity()
	addend := p
	for i := 0; i < k.BitLen(); i++ {
		if k.Bit(i) == 1 {
			result = add(result, addend)
		}
		addend = double(addend)
	}
	return result
}

// recoverPoint returns the public key that produced (r, s) over hash, or nil
// when the signature cannot be recovered.
//
// The recovery id picks which of the two points with x = r was used: the parity
// of y. Ethereum only uses the low bit, so recovery ids 2 and 3 (x = r + n) are
// rejected here rather than silently treated as 0 and 1.
func recoverPoint(hash *big.Int, recoveryID int, r, s *big.Int) *point {
	if recoveryID < 0 || recoveryID > 1 {
		return nil
	}
	if r.Sign() <= 0 || r.Cmp(curveN) >= 0 || s.Sign() <= 0 || s.Cmp(curveN) >= 0 {
		return nil
	}
	// x = r, then y from y^2 = x^3 + 7. p = 3 mod 4, so the square root is
	// a^((p+1)/4).
	x := new(big.Int).Set(r)
	ySquared := modP(new(big.Int).Add(new(big.Int).Exp(x, big.NewInt(3), curveP), big.NewInt(7)))
	exponent := new(big.Int).Rsh(new(big.Int).Add(curveP, big.NewInt(1)), 2)
	y := new(big.Int).Exp(ySquared, exponent, curveP)
	if modP(new(big.Int).Mul(y, y)).Cmp(ySquared) != 0 {
		return nil // r is not the x coordinate of a point on the curve
	}
	if int(y.Bit(0)) != recoveryID {
		y = modP(new(big.Int).Neg(y))
	}
	bigR := point{x: x, y: y}

	// Q = r^-1 (sR - eG)
	rInverse := new(big.Int).ModInverse(r, curveN)
	if rInverse == nil {
		return nil
	}
	e := new(big.Int).Mod(hash, curveN)
	sR := scalarMult(new(big.Int).Mod(s, curveN), bigR)
	eG := scalarMult(e, generator())
	negEG := eG
	if !negEG.inf {
		negEG = point{x: negEG.x, y: modP(new(big.Int).Neg(negEG.y))}
	}
	sum := add(sR, negEG)
	if sum.inf {
		return nil
	}
	public := scalarMult(rInverse, sum)
	if public.inf {
		return nil
	}
	return &public
}

// recoverAddress returns the address that signed hash, or nil when the signature
// does not recover to a point.
func recoverAddress(hash []byte, recoveryID int, r, s *big.Int) *Address {
	public := recoverPoint(new(big.Int).SetBytes(hash), recoveryID, r, s)
	if public == nil {
		return nil
	}
	// The address is the last 20 bytes of keccak256(x || y): the uncompressed
	// key without its 0x04 prefix byte. Keeping the prefix would hash 65 bytes
	// instead of 64 and give an address that matches nothing on chain.
	encoded := make([]byte, 0, 64)
	encoded = append(encoded, public.x.FillBytes(make([]byte, 32))...)
	encoded = append(encoded, public.y.FillBytes(make([]byte, 32))...)
	hashOfKey := Keccak256(encoded)
	var address Address
	copy(address[:], hashOfKey[12:])
	return &address
}
