package vtpm

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	_ "crypto/sha1" // registers SHA-1 for crypto.Hash
	"crypto/sha256"
	_ "crypto/sha512" // registers SHA-384/512 for crypto.Hash
	"errors"
	"io"
	"math/big"
)

func cryptoHash(alg uint16) crypto.Hash {
	switch alg {
	case algSHA1:
		return crypto.SHA1
	case algSHA256:
		return crypto.SHA256
	case algSHA384:
		return crypto.SHA384
	case algSHA512:
		return crypto.SHA512
	}
	return 0
}

// implementedHashes lists the hash algorithms in ascending algorithm order.
var implementedHashes = []uint16{algSHA1, algSHA256, algSHA384, algSHA512}

func hashSize(alg uint16) int {
	h := cryptoHash(alg)
	if h == 0 {
		return 0
	}
	return h.Size()
}

func hashBytes(alg uint16, data ...[]byte) []byte {
	h := cryptoHash(alg).New()
	for _, d := range data {
		h.Write(d)
	}
	return h.Sum(nil)
}

func hmacBytes(alg uint16, key []byte, data ...[]byte) []byte {
	m := hmac.New(cryptoHash(alg).New, key)
	for _, d := range data {
		m.Write(d)
	}
	return m.Sum(nil)
}

func labelBytes(label string) []byte {
	b := []byte(label)
	if len(b) == 0 || b[len(b)-1] != 0 {
		b = append(b, 0)
	}
	return b
}

// kdfa is the SP800-108 counter-mode KDF from TPM 2.0 Part 1, 11.4.10.2.
func kdfa(alg uint16, key []byte, label string, u, v []byte, bits int) []byte {
	n := (bits + 7) / 8
	out := make([]byte, 0, n+hashSize(alg))
	lbl := labelBytes(label)
	for i := uint32(1); len(out) < n; i++ {
		m := hmac.New(cryptoHash(alg).New, key)
		m.Write(u32be(i))
		m.Write(lbl)
		m.Write(u)
		m.Write(v)
		m.Write(u32be(uint32(bits)))
		out = m.Sum(out)
	}
	out = out[:n]
	if bits%8 != 0 {
		out[0] &= byte(1<<(bits%8)) - 1
	}
	return out
}

// kdfe is the SP800-56A concatenation KDF from TPM 2.0 Part 1, 11.4.10.3.
func kdfe(alg uint16, z []byte, label string, u, v []byte, bits int) []byte {
	n := (bits + 7) / 8
	out := make([]byte, 0, n+hashSize(alg))
	lbl := labelBytes(label)
	for i := uint32(1); len(out) < n; i++ {
		h := cryptoHash(alg).New()
		h.Write(u32be(i))
		h.Write(z)
		h.Write(lbl)
		h.Write(u)
		h.Write(v)
		out = h.Sum(out)
	}
	return out[:n]
}

func aesCFB(key, iv, data []byte, encrypt bool) []byte {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	if iv == nil {
		iv = make([]byte, aes.BlockSize)
	}
	out := make([]byte, len(data))
	if encrypt {
		cipher.NewCFBEncrypter(b, iv).XORKeyStream(out, data)
	} else {
		cipher.NewCFBDecrypter(b, iv).XORKeyStream(out, data)
	}
	return out
}

// kdfStream is a deterministic byte stream used to derive primary objects
// from a hierarchy seed, so that CreatePrimary is reproducible.
type kdfStream struct {
	key    []byte
	prefix []byte
	ctr    uint32
	buf    []byte
}

func newKDFStream(seed []byte, label string, context ...[]byte) *kdfStream {
	p := labelBytes(label)
	for _, c := range context {
		p = append(p, c...)
	}
	return &kdfStream{key: seed, prefix: p}
}

func (s *kdfStream) Read(p []byte) (int, error) {
	for len(s.buf) < len(p) {
		s.ctr++
		m := hmac.New(sha256.New, s.key)
		m.Write(s.prefix)
		m.Write(u32be(s.ctr))
		s.buf = m.Sum(s.buf)
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

func readFull(r io.Reader, n int) []byte {
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		panic(err)
	}
	return b
}

const rsaDefaultExponent = 65537

// genPrime draws candidates from r until one is a probable prime with the
// top two bits set, so the product of two primes has exactly 2*bits bits.
func genPrime(r io.Reader, bits, e int) *big.Int {
	one := big.NewInt(1)
	bigE := big.NewInt(int64(e))
	buf := make([]byte, bits/8)
	for {
		if _, err := io.ReadFull(r, buf); err != nil {
			panic(err)
		}
		buf[0] |= 0xC0
		buf[len(buf)-1] |= 1
		p := new(big.Int).SetBytes(buf)
		pm1 := new(big.Int).Sub(p, one)
		if new(big.Int).GCD(nil, nil, bigE, pm1).Cmp(one) != 0 {
			continue
		}
		if p.ProbablyPrime(20) {
			return p
		}
	}
}

func rsaFromPrimes(e int, p, q *big.Int) (*rsa.PrivateKey, error) {
	one := big.NewInt(1)
	n := new(big.Int).Mul(p, q)
	p1 := new(big.Int).Sub(p, one)
	q1 := new(big.Int).Sub(q, one)
	g := new(big.Int).GCD(nil, nil, p1, q1)
	lambda := new(big.Int).Div(new(big.Int).Mul(p1, q1), g)
	d := new(big.Int).ModInverse(big.NewInt(int64(e)), lambda)
	if d == nil {
		return nil, errors.New("exponent not invertible")
	}
	key := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: e}, D: d, Primes: []*big.Int{p, q}}
	key.Precompute()
	if err := key.Validate(); err != nil {
		return nil, err
	}
	return key, nil
}

func deriveRSA(r io.Reader, bits, e int) *rsa.PrivateKey {
	for {
		p := genPrime(r, bits/2, e)
		q := genPrime(r, bits/2, e)
		if p.Cmp(q) == 0 {
			continue
		}
		if key, err := rsaFromPrimes(e, p, q); err == nil && key.N.BitLen() == bits {
			return key
		}
	}
}

// rsaFromPublicAndPrime rebuilds a private key from the modulus and the one
// prime stored in TPMT_SENSITIVE.
func rsaFromPublicAndPrime(n *big.Int, e int, p *big.Int) (*rsa.PrivateKey, error) {
	if p.Sign() <= 0 || p.Cmp(big.NewInt(1)) == 0 || p.Cmp(n) >= 0 {
		return nil, errors.New("invalid prime")
	}
	q, m := new(big.Int).QuoRem(n, p, new(big.Int))
	if m.Sign() != 0 {
		return nil, errors.New("prime does not divide modulus")
	}
	return rsaFromPrimes(e, p, q)
}

type curveInfo struct {
	id   uint16
	ec   elliptic.Curve
	ecdh ecdh.Curve
	size int
}

var curves = []*curveInfo{
	{id: curveP256, ec: elliptic.P256(), ecdh: ecdh.P256(), size: 32},
	{id: curveP384, ec: elliptic.P384(), ecdh: ecdh.P384(), size: 48},
	{id: curveP521, ec: elliptic.P521(), ecdh: ecdh.P521(), size: 66},
}

func curveFor(id uint16) *curveInfo {
	for _, c := range curves {
		if c.id == id {
			return c
		}
	}
	return nil
}

func deriveECC(r io.Reader, c *curveInfo) *ecdsa.PrivateKey {
	buf := readFull(r, c.size+8)
	n := c.ec.Params().N
	d := new(big.Int).SetBytes(buf)
	d.Mod(d, new(big.Int).Sub(n, big.NewInt(1)))
	d.Add(d, big.NewInt(1))
	k, err := eccFromScalar(c, d.FillBytes(make([]byte, c.size)))
	if err != nil {
		panic(err)
	}
	return k
}

func eccFromScalar(c *curveInfo, d []byte) (*ecdsa.PrivateKey, error) {
	if len(d) > c.size {
		return nil, errors.New("scalar too large")
	}
	db := make([]byte, c.size)
	copy(db[c.size-len(d):], d)
	priv, err := c.ecdh.NewPrivateKey(db)
	if err != nil {
		return nil, err
	}
	pub := priv.PublicKey().Bytes()
	return &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: c.ec,
			X:     new(big.Int).SetBytes(pub[1 : 1+c.size]),
			Y:     new(big.Int).SetBytes(pub[1+c.size:]),
		},
		D: new(big.Int).SetBytes(db),
	}, nil
}

func padLeft(b []byte, n int) ([]byte, bool) {
	if len(b) > n {
		return nil, false
	}
	out := make([]byte, n)
	copy(out[n-len(b):], b)
	return out, true
}

func eccPublicKey(c *curveInfo, x, y []byte) (*ecdh.PublicKey, error) {
	px, ok1 := padLeft(x, c.size)
	py, ok2 := padLeft(y, c.size)
	if !ok1 || !ok2 {
		return nil, errors.New("coordinate too large")
	}
	return c.ecdh.NewPublicKey(append(append([]byte{4}, px...), py...))
}

// eccShared returns the x coordinate of d*Q.
func eccShared(c *curveInfo, d *big.Int, x, y []byte) ([]byte, error) {
	pub, err := eccPublicKey(c, x, y)
	if err != nil {
		return nil, err
	}
	priv, err := c.ecdh.NewPrivateKey(d.FillBytes(make([]byte, c.size)))
	if err != nil {
		return nil, err
	}
	return priv.ECDH(pub)
}

// eccEphemeral returns a fresh key pair as (scalar, x, y).
func eccEphemeral(rnd io.Reader, c *curveInfo) (*big.Int, []byte, []byte, error) {
	priv, err := c.ecdh.GenerateKey(rnd)
	if err != nil {
		return nil, nil, nil, err
	}
	pub := priv.PublicKey().Bytes()
	return new(big.Int).SetBytes(priv.Bytes()), pub[1 : 1+c.size], pub[1+c.size:], nil
}

// protect produces the TPM2B_PRIVATE body for a child object: an outer HMAC
// followed by the AES-CFB encrypted, size-prefixed inner structure.
func protect(nameAlg uint16, seed []byte, symBits int, name, inner []byte) []byte {
	var plain writer
	plain.tpm2b(inner)
	symKey := kdfa(nameAlg, seed, "STORAGE", name, nil, symBits)
	enc := aesCFB(symKey, nil, plain.b, true)
	hmacKey := kdfa(nameAlg, seed, "INTEGRITY", nil, nil, hashSize(nameAlg)*8)
	var w writer
	w.tpm2b(hmacBytes(nameAlg, hmacKey, enc, name))
	w.raw(enc)
	return w.b
}

func unprotect(nameAlg uint16, seed []byte, symBits int, name, blob []byte) ([]byte, uint32) {
	r := newReader(blob)
	integrity := r.tpm2b()
	if r.bad {
		return nil, rcInsufficient
	}
	enc := r.b
	hmacKey := kdfa(nameAlg, seed, "INTEGRITY", nil, nil, hashSize(nameAlg)*8)
	if !hmac.Equal(integrity, hmacBytes(nameAlg, hmacKey, enc, name)) {
		return nil, rcIntegrity
	}
	symKey := kdfa(nameAlg, seed, "STORAGE", name, nil, symBits)
	pr := newReader(aesCFB(symKey, nil, enc, false))
	inner := pr.tpm2b()
	if pr.done() != rcSuccess {
		return nil, rcIntegrity
	}
	return inner, rcSuccess
}

// paramCrypt applies session parameter encryption to a TPM2B body.
func paramCrypt(s *session, key, newer, older, data []byte, encrypt bool) []byte {
	if s.sym.alg == algXOR {
		mask := kdfa(s.authHash, key, "XOR", newer, older, len(data)*8)
		out := make([]byte, len(data))
		for i := range data {
			out[i] = data[i] ^ mask[i]
		}
		return out
	}
	kb := int(s.sym.keyBits) / 8
	k := kdfa(s.authHash, key, "CFB", newer, older, int(s.sym.keyBits)+aes.BlockSize*8)
	return aesCFB(k[:kb], k[kb:], data, encrypt)
}
