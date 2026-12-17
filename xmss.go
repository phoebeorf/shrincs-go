package shrincs

// XMSS and the hypertree on the stateless path (spec: "XMSS (stateless)").

// An XMSS tree here has height SphxXmssHeight (9), so 512 WOTS-TW keys as
// leaves. The hypertree stacks SphxLayerCount (5) layers of such trees: the
// leaves of each tree sign the roots of the trees in the layer below. The
// single tree at the top layer has root sl_root, the stateless half of the
// SHRINCS public key. At the bottom, layer 0 signs a FORS public key.

// xmssPubkeyFromSig recomputes the root of one XMSS tree from a WOTS-TW
// signature on msg made with leaf keypairIndex, and its authentication path.
// Spec: xmss_pubkey_from_sig.

// Signature layout: WOTS-TW signature (560 bytes) || 9 siblings (16 bytes each).
func xmssPubkeyFromSig(keypairIndex uint32, sig []byte, msg *Node, pkSeed *Node,
	layer uint8, tree uint64) Node {

	wotsSig := sig[:WotsTwChainsSize]
	authPath := sig[WotsTwChainsSize:SphxXmssSignatureSize]

	node := wotsTwPubkeyFromSig(wotsSig, msg, pkSeed, layer, tree, keypairIndex)
	for k := 0; k < SphxXmssHeight; k++ {
		parent := XmssTreeAddr(layer, tree, uint32(k+1), keypairIndex>>(k+1))
		var sibling Node
		copy(sibling[:], authPath[k*NodeSize:(k+1)*NodeSize])
		if (keypairIndex>>k)%2 == 1 { // we are the right child
			node = H(pkSeed, parent, &sibling, &node)
		} else { // we are the left child
			node = H(pkSeed, parent, &node, &sibling)
		}
	}
	return node
}

// hypertreeVerify walks up the 5 layers. At each layer the XMSS tree
// treeIndex, leaf leafIndex, signs the root computed at the layer below
// (starting with msg, the FORS public key). The top root must equal slRoot.
// Spec: hypertree_verify.

// Moving up a layer, the low 9 bits of treeIndex become the leaf index in the
// parent tree, and the rest become the parent tree's index.
func hypertreeVerify(msg Node, sig []byte, pkSeed *Node, treeIndex uint64,
	leafIndex uint32, slRoot *Node) bool {

	for j := 0; j < SphxLayerCount; j++ {
		layerSig := sig[j*SphxXmssSignatureSize : (j+1)*SphxXmssSignatureSize]
		msg = xmssPubkeyFromSig(leafIndex, layerSig, &msg, pkSeed, uint8(j), treeIndex)
		leafIndex = uint32(treeIndex % (1 << SphxXmssHeight))
		treeIndex >>= SphxXmssHeight
	}
	return msg == *slRoot
}