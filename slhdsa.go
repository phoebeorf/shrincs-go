package shrincs

// SLH-DSA verification: ties FORS and the hypertree together (spec:
// "SLH-DSA"). It follows FIPS-205 with SHRINCS's own parameters.

// slhDsaDigestMessage hashes the message with H_msg_sl and splits the first
// 24 bytes of the result into:

//	bytes  0..16  the FORS digest (17 bytes, picks one leaf in each FORS tree)
//	bytes 17..21  tree index (5 bytes, keep the low 36 bits): which bottom XMSS tree
//	bytes 22..23  leaf index (2 bytes, keep the low 9 bits): which leaf in it

// Spec: slh_dsa_digest_message.
func slhDsaDigestMessage(r, pkSeed, slRoot *Node, msg []byte) (forsDigest []byte,
	treeIndex uint64, leafIndex uint32) {

	d := H_msg_sl(r, pkSeed, slRoot, msg)
	forsDigest = d[:ForsDigestSize]

	treeBytes := d[ForsDigestSize : ForsDigestSize+SphxDigestTreeIndexSize]
	leafBytes := d[ForsDigestSize+SphxDigestTreeIndexSize : SphxDigestPrefixSize]
	for _, b := range treeBytes {
		treeIndex = treeIndex<<8 | uint64(b)
	}
	for _, b := range leafBytes {
		leafIndex = leafIndex<<8 | uint32(b)
	}
	treeIndex %= 1 << SphxTreeIndexBits
	leafIndex %= 1 << SphxXmssHeight
	return forsDigest, treeIndex, leafIndex
}

// slhDsaVerify checks a stateless signature body (no indicator byte).
// Spec: slh_dsa_verify.

// Signature layout: R (16) || FORS signature (2240) || hypertree signature (3520).
func slhDsaVerify(msg, sig, ctx []byte, pkSeed, slRoot *Node) bool {
	if len(ctx) > 255 || len(sig) != SphxSignatureSize {
		return false
	}
	// FIPS-205 "pure" message encoding: 0x00 || len(ctx) || ctx || message.
	m := make([]byte, 0, 2+len(ctx)+len(msg))
	m = append(m, 0, byte(len(ctx)))
	m = append(m, ctx...)
	m = append(m, msg...)

	var r Node
	copy(r[:], sig[:16])
	forsSig := sig[16 : 16+ForsSignatureSize]
	htSig := sig[16+ForsSignatureSize:]

	forsDigest, treeIndex, leafIndex := slhDsaDigestMessage(&r, pkSeed, slRoot, m)
	forsPk := forsPubkeyFromSig(forsSig, forsDigest, pkSeed, 0, treeIndex, leafIndex)
	return hypertreeVerify(forsPk, htSig, pkSeed, treeIndex, leafIndex, slRoot)
}