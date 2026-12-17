package shrincs

import (
	"crypto/sha256"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// BenchmarkVerify measures SHRINCS verification for every test vector.

//	go test -bench . -benchmem
func BenchmarkVerify(b *testing.B) {
	for _, v := range loadVectors(b) {
		b.Run(v.Name, func(b *testing.B) {
			b.SetBytes(int64(len(v.Signature)))
			for i := 0; i < b.N; i++ {
				if !Verify(v.Message, v.Signature, v.Ctx, v.PubKey) {
					b.Fatal("valid signature rejected")
				}
			}
		})
	}
}

// BenchmarkSchnorrVerify is the baseline: BIP340 Schnorr verification with
// btcec, the library btcd uses today.
func BenchmarkSchnorrVerify(b *testing.B) {
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		b.Fatal(err)
	}
	hash := sha256.Sum256([]byte("hello"))
	sig, err := schnorr.Sign(priv, hash[:])
	if err != nil {
		b.Fatal(err)
	}
	pub := priv.PubKey()
	b.SetBytes(schnorr.SignatureSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !sig.Verify(hash[:], pub) {
			b.Fatal("schnorr verify failed")
		}
	}
}