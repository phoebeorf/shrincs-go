package shrincs

// WOTS-TW: the one-time signature on the stateless path (spec: "WOTS-TW").
// It is the WOTS+ of SLH-DSA (FIPS-205), kept for compatibility.

// Same idea as WOTS+C (hash chains of 16 values), but instead of grinding to
// a constant sum it adds a checksum: 32 message chains plus 3 checksum
// chains, 35 in total. Raising any message number to forge a signature
// lowers the checksum, and a lower checksum would need a hash preimage.

// wotsTwChainIter hashes node along chain chainIndex of keypair keypairIndex,
// from position start to position stop. Spec: wots_tw_chain_iter.
func wotsTwChainIter(node Node, start, stop uint32, pkSeed *Node,
	layer uint8, tree uint64, keypairIndex, chainIndex uint32) Node {

	for j := start; j < stop; j++ {
		node = F(pkSeed, WotsTwHashAddr(layer, tree, keypairIndex, chainIndex, j), &node)
	}
	return node
}

// wotsTwMessageToIndexes turns a 16-byte message into 35 chain positions:
// 32 from the message itself, then 3 that encode the checksum.
// Spec: wots_tw_message_to_indexes.
func wotsTwMessageToIndexes(msg *Node) []int {
	idx := base2b(msg[:], WotsTwChainBits, WotsTwChainCount1)

	const checksumMax = WotsTwChainCount1 * (1<<WotsTwChainBits - 1) // 480
	checksum := checksumMax
	for _, v := range idx {
		checksum -= v
	}

	// Checksum as WotsTwChainCount2 base-16 digits, most significant first.
	digits := make([]int, WotsTwChainCount2)
	for i := 0; i < WotsTwChainCount2; i++ {
		digits[WotsTwChainCount2-1-i] = (checksum >> (WotsTwChainBits * i)) % (1 << WotsTwChainBits)
	}
	return append(idx, digits...)
}

// wotsTwPubkeyFromSig recovers a WOTS-TW public key from a signature (35
// chain values of 16 bytes). Spec: wots_tw_pubkey_from_sig.
func wotsTwPubkeyFromSig(sig []byte, msg *Node, pkSeed *Node,
	layer uint8, tree uint64, keypairIndex uint32) Node {

	indexes := wotsTwMessageToIndexes(msg)
	const chainEnd = 1<<WotsTwChainBits - 1 // 15
	tips := make([]byte, 0, WotsTwChainsSize)
	for i := 0; i < WotsTwChainCount; i++ {
		var node Node
		copy(node[:], sig[i*NodeSize:(i+1)*NodeSize])
		tip := wotsTwChainIter(node, uint32(indexes[i]), chainEnd, pkSeed,
			layer, tree, keypairIndex, uint32(i))
		tips = append(tips, tip[:]...)
	}
	return T_sl(pkSeed, WotsTwPkAddr(layer, tree, keypairIndex), tips)
}