package shrincs

// FXMSS: the Merkle tree on the stateful path (spec: "FXMSS").

// Many WOTS+C public keys sit at positions in one binary tree of height
// FxmssHeight (255). The root, sf_root, is the stateful half of the SHRINCS
// public key. A node is named by (height, index): the root is (255, 0), and
// the children of (h, i) are (h-1, 2i) and (h-1, 2i+1).

// The signer chooses which nodes are WOTS+C leaves (the tree "shape"), but the
// verifier does not need to know it. It only needs the leaf's position and
// one sibling hash per level up to the root: the authentication path.

// fxmssPubkeyFromSig recomputes the FXMSS root from a signature made with the
// WOTS+C leaf at (leafHeight, leafIndex). It returns ok=false if the WOTS+C
// counter is invalid. The caller compares the returned root with sf_root.
// Spec: fxmss_pubkey_from_sig.

// Signature layout: WOTS+C signature (2 + 512 bytes) || authentication path
// (one 16-byte sibling per level, from the leaf upwards).
func fxmssPubkeyFromSig(leafIndex uint32, leafHeight uint8, sig []byte,
	digest *[32]byte, pkSeed *Node) (root Node, ok bool) {

	leafDepth := FxmssHeight - int(leafHeight)
	if len(sig) != 2+WotsCChainsSize+NodeSize*leafDepth {
		return Node{}, false
	}
	wotsSig := sig[:2+WotsCChainsSize]
	authPath := sig[2+WotsCChainsSize:]

	node, ok := wotsCPubkeyFromSig(wotsSig, digest, pkSeed, leafHeight, uint64(leafIndex))
	if !ok {
		return Node{}, false
	}

	for level := 0; level < leafDepth; level++ {
		// Index of the node on our path at this level. Shifting a uint32 by 32
		// or more gives 0 in Go, which matches the spec's exact integers.
		ancestor := uint64(leafIndex) >> level
		parent := FxmssTreeAddr(leafHeight+uint8(level)+1, ancestor>>1)
		var sibling Node
		copy(sibling[:], authPath[level*NodeSize:(level+1)*NodeSize])

		if ancestor%2 == 0 { // we are the left child
			node = H(pkSeed, parent, &node, &sibling)
		} else { // we are the right child
			node = H(pkSeed, parent, &sibling, &node)
		}
	}
	return node, true
}