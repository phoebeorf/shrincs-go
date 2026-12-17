package shrincs

import ( 
	"encoding/hex" 
	"reflect" 
	"testing" 
)

// A real WOTS+C signature made with the Python reference: 
 
// sk_seed = bytes(range(50, 66)), pk_seed = bytes(range(16)) 
// digest = bytes(range(100, 132)), leaf height 3, leaf index 5 
// sig = wots_c_sign(digest, sk_seed, pk_seed, 3, 5, 0, 8) 
// pub = wots_c_pubkey_gen(sk_seed, pk_seed, 3, 5, 0, 8) 
const ( 
	wotsCTestSig = 
"0032bd2b6036e3e6f4c3f74e091222b4565cb24ec783a4cae51d4b395f04c9919e5dc4b03362a4acc874bd9727cead2e7d91995fca6f3fada2d11a378d16f7d448974a33f5413be2eee92a00d7613ef81d2390c2f7b2e5787da902973ba05577cf6e72e4835a630ff5285d57159bc7efbbebb1f8c0109f75f1c6e87e45a2e4e8fcd6916f55d06d63b5b275fa7027af4ed74bec689aaf35148952f26ce109f2825c303453f23144d1397f94a0462d3a6afa2a2ec8bd11a629cc947116faf4696542dfb84ac1380076cf47bf72381b029c6b0400891a16db137e30c6bd800b48559c221b04e426115fff39cbee02c084e52e56aefdcede505aa908f7a275f514b4499a398f008f2febcdf3a125ce3f804425f3003572539d96d6120764953ab752549a686a64b9703bd0b595dd43c5396f19c7c6613db4872498e70d79a7bae530fe02df9b457d8ded19096b927deee7d5c8ace8cff3d5f8cb42789022ee38756ae3110687f30d26f99bfd4f419b3b7d6b525a6c25bf1f01b049f91bcfd4f02cf44ca911641d2ce8d24b4c5ad953f7d6ea4d47fd51387a24d73a9be83af17657bec0b54a3ea65a140688a1a7c392a5d35973bd42f11af62e1997d28d0ad30383c84cc05ac3b07283cbb99459cc5ec98da4ff32fc2f4bb6656d0c780c1da195d7c44e61108dc98e5fd5b1fc329d63a94e07b451d9bc82cdf84433dee0ca08616f32dda2" 
	wotsCTestPub = "2e475a0fb987f6b795825a230815f3f0" 
)

func wotsCTestInputs(t *testing.T) (sig []byte, digest *[32]byte, pk *Node) { 
	t.Helper() 
	sig, err := hex.DecodeString(wotsCTestSig) 
	if err != nil { 
		t.Fatal(err) 
	} 
	var d [32]byte 
	copy(d[:], seq(100, 32)) 
	return sig, &d, node(seq(0, 16)) 
}

func TestWotsCChainIter(t *testing.T) { 
	got := wotsCChainIter(*node(seq(16, 16)), 3, 15, node(seq(0, 16)), 7, 9, 4) 
	checkHex(t, "wots_c_chain_iter", got[:], "bb0aec074d2df699f98080c20fc75806")
	
	// start == stop does no hashing.
	in := *node(seq(16, 16))
	if got := wotsCChainIter(in, 15, 15, node(seq(0, 16)), 7, 9, 4); got != in {
		t.Error("chain iteration with start == stop changed the node")
	}
}

func TestWotsCMapDigest(t *testing.T) { 
	_, d, pk := wotsCTestInputs(t)

	// Counter 50 is the one the Python signer found.
	got, ok := wotsCMapDigest(pk, d, 3, 5, 50)
	want := []int{8, 7, 15, 4, 13, 10, 8, 10, 4, 1, 11, 5, 8, 0, 14, 5, 15, 9, 10, 13, 4, 5, 13, 12, 3, 8, 4, 5, 7, 3, 0, 6}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("counter 50: got %v ok=%v, want %v", got, ok, want)
	}
	// Counter 0 does not give the constant sum.
	if _, ok := wotsCMapDigest(pk, d, 3, 5, 0); ok {
		t.Error("counter 0 accepted")
	}
}

func TestWotsCPubkeyFromSig(t *testing.T) { 
	sig, d, pk := wotsCTestInputs(t)
	
	got, ok := wotsCPubkeyFromSig(sig, d, pk, 3, 5)
	if !ok {
		t.Fatal("valid signature rejected")
	}
	checkHex(t, "pubkey", got[:], wotsCTestPub)

	// Changing a chain value gives a different public key.
	bad := append([]byte(nil), sig...)
	bad[100] ^= 1
	if got, ok := wotsCPubkeyFromSig(bad, d, pk, 3, 5); ok && hex.EncodeToString(got[:]) == wotsCTestPub {
		t.Error("tampered chain value still gives the right public key")
	}

	// Changing the counter (almost always) breaks the constant sum.
	bad = append([]byte(nil), sig...)
	bad[1] ^= 1
	if _, ok := wotsCPubkeyFromSig(bad, d, pk, 3, 5); ok {
		t.Error("tampered counter accepted")
	}

	// The same signature at another leaf position gives a different key.
	if got, ok := wotsCPubkeyFromSig(sig, d, pk, 3, 6); ok && hex.EncodeToString(got[:]) == wotsCTestPub {
		t.Error("signature verified at the wrong leaf")
	}

	// Wrong length is rejected.
	if _, ok := wotsCPubkeyFromSig(sig[:len(sig)-1], d, pk, 3, 5); ok {
		t.Error("short signature accepted")
	}
}