package shrincs

// Verify reports whether signature is a valid SHRINCS signature on message
// under pubkey, made with the same ctx. Spec: shrincs_verify.
//
// Public key layout (48 bytes): pk_seed || sl_root || sf_root.
//
// The first signature byte, the indicator, picks the path:
//   - FxmssHeight (255): stateless signature (SLH-DSA path)
//   - anything lower:    stateful signature, the byte is the WOTS+C leaf height
func Verify(message, signature, ctx, pubkey []byte) bool {
	if len(ctx) > 255 || len(pubkey) != PubKeySize || len(signature) == 0 {
		return false
	}
	var pkSeed, slRoot, sfRoot Node
	copy(pkSeed[:], pubkey[0:16])
	copy(slRoot[:], pubkey[16:32])
	copy(sfRoot[:], pubkey[32:48])

	if signature[0] == FxmssHeight {
		return verifyStateless(message, signature[1:], ctx, &pkSeed, &slRoot, &sfRoot)
	}
	return verifyStateful(message, signature, ctx, &pkSeed, &slRoot, &sfRoot)
}

// verifyStateful checks a stateful signature.
//
// Layout: indicator = leaf height (1) || R (16) || leaf index (1 to 4 bytes)
// || FXMSS signature. The leaf index takes ceil(min(depth, 32) / 8) bytes,
// where depth = 255 - leaf height.
func verifyStateful(message, sig, ctx []byte, pkSeed, slRoot, sfRoot *Node) bool {
	if len(sig) < SFSignatureSizeMin || len(sig) > SFSignatureSizeMax {
		return false
	}
	leafHeight := sig[0]
	var r Node
	copy(r[:], sig[1:17])

	leafDepth := FxmssHeight - int(leafHeight)
	indexSize := (min(leafDepth, FxmssIndexBits) + 7) / 8
	var leafIndex uint32
	for _, b := range sig[17 : 17+indexSize] {
		leafIndex = leafIndex<<8 | uint32(b)
	}
	// A tree of depth d has only 2^d positions at the leaf's height.
	if leafDepth < FxmssIndexBits && uint64(leafIndex) >= 1<<leafDepth {
		return false
	}

	fxmssSig := sig[17+indexSize:]
	if len(fxmssSig) != 2+WotsCChainsSize+leafDepth*NodeSize {
		return false
	}

	// Bind the signature to the context and to the stateless half of the key:
	// 0x00 || len(ctx) || ctx || sl_root || message
	bound := make([]byte, 0, 2+len(ctx)+NodeSize+len(message))
	bound = append(bound, 0, byte(len(ctx)))
	bound = append(bound, ctx...)
	bound = append(bound, slRoot[:]...)
	bound = append(bound, message...)

	digest := H_msg_sf(&r, pkSeed, sfRoot, leafHeight, leafIndex, bound)
	root, ok := fxmssPubkeyFromSig(leafIndex, leafHeight, fxmssSig, &digest, pkSeed)
	return ok && root == *sfRoot
}

// verifyStateless checks a stateless signature (without its indicator byte).
// The message is prefixed with sf_root, which binds the stateless signature
// to the stateful half of the key.
func verifyStateless(message, sig, ctx []byte, pkSeed, slRoot, sfRoot *Node) bool {
	bound := make([]byte, 0, NodeSize+len(message))
	bound = append(bound, sfRoot[:]...)
	bound = append(bound, message...)
	return slhDsaVerify(bound, sig, ctx, pkSeed, slRoot)
}