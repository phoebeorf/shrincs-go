package shrincs

// FORS: Forest Of Random Subsets, the few-time signature at the bottom of the
// stateless path (spec: "FORS").

// A FORS key is SphxForsCount (10) Merkle trees, each of height
// SphxForsHeight (13), so 8192 secret leaves per tree. The message digest
// picks one leaf in every tree. The signature reveals that leaf's secret
// value and its authentication path, for each of the 10 trees. The public
// key is T_k of the 10 roots.

// All 10 trees share one address space: tree i covers leaf indexes
// [i*8192, (i+1)*8192), so the ADRS "tree index" is i*8192 + chosen leaf.

// forsPubkeyFromSig recomputes the FORS public key from a signature on the
// 17-byte FORS digest. Spec: fors_pubkey_from_sig.

// Signature layout, for each of the 10 trees:
// secret leaf value (16 bytes) || 13 siblings (16 bytes each).
func forsPubkeyFromSig(sig []byte, digest []byte, pkSeed *Node,
	layer uint8, tree uint64, keypairIndex uint32) Node {

	indexSet := base2b(digest, SphxForsHeight, SphxForsCount)

	roots := make([]byte, 0, SphxForsCount*NodeSize)
	for i := 0; i < SphxForsCount; i++ {
		offset := i * NodeSize * (SphxForsHeight + 1)
		var preimage Node
		copy(preimage[:], sig[offset:offset+NodeSize])
		treeIndex := uint32(i)<<SphxForsHeight + uint32(indexSet[i])

		// The leaf is the hash of the revealed secret value.
		node := F(pkSeed, ForsTreeAddr(layer, tree, keypairIndex, 0, treeIndex), &preimage)
		for j := 0; j < SphxForsHeight; j++ {
			parent := ForsTreeAddr(layer, tree, keypairIndex, uint32(j+1), treeIndex>>(j+1))
			sOff := offset + NodeSize*(j+1)
			var sibling Node
			copy(sibling[:], sig[sOff:sOff+NodeSize])
			if (treeIndex>>j)%2 == 1 { // we are the right child
				node = H(pkSeed, parent, &sibling, &node)
			} else { // we are the left child
				node = H(pkSeed, parent, &node, &sibling)
			}
		}
		roots = append(roots, node[:]...)
	}
	return T_k(pkSeed, ForsRootsAddr(layer, tree, keypairIndex), roots)
}