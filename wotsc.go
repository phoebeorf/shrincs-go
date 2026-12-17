package shrincs

import "encoding/binary"

// WOTS+C: the one-time signature used on the stateful path (spec: "WOTS+C").

// A WOTS+C key has WotsCChainCount (32) hash chains, each 2^WotsCChainBits
// (16) values long. To sign, the message digest is turned into 32 numbers
// between 0 and 15, and for each chain the signer reveals the value at that
// position. The verifier hashes each revealed value forward to the end of its
// chain and compresses the 32 chain ends into the public key.

// Instead of a checksum, WOTS+C requires the 32 numbers to add up to exactly
// WotsCConstantSum (240). The signer tries counters until one gives that sum
// ("grinding") and puts the counter in the first 2 bytes of the signature.
// So raising one number to forge a signature forces lowering another, which
// would need a hash preimage. It also means every verification does exactly
// 32*15 - 240 = 240 F calls.

// wotsCChainIter hashes node forward along chain chainIndex, from position
// start to position stop, and returns the value at stop.
// Spec: wots_c_chain_iter.
func wotsCChainIter(node Node, start, stop uint32, pkSeed *Node,
	nodeHeight uint8, nodeIndex uint64, chainIndex uint32) Node {

	for j := start; j < stop; j++ {
		node = F(pkSeed, WotsCHashAddr(nodeHeight, nodeIndex, chainIndex, j), &node)
	}
	return node
}

// wotsCMapDigest turns a message digest and a grinding counter into the 32
// chain positions. It returns ok=false if they do not sum to
// WotsCConstantSum, which means the counter is invalid.
// Spec: wots_c_map_digest.
func wotsCMapDigest(pkSeed *Node, digest *[32]byte, nodeHeight uint8,
	nodeIndex uint64, counter uint16) (indexes []int, ok bool) {

	hashed := H_grind(pkSeed, WotsCGrindAddr(nodeHeight, nodeIndex), digest, counter)
	indexes = base2b(hashed[:], WotsCChainBits, WotsCChainCount)
	sum := 0
	for _, v := range indexes {
		sum += v
	}
	if sum != WotsCConstantSum {
		return nil, false
	}
	return indexes, true
}

// wotsCPubkeyFromSig recovers the WOTS+C public key from a signature. It
// returns ok=false if the signature's counter is invalid. A signature with
// wrong chain values still returns a key, just the wrong one: the caller
// finds out when the FXMSS root does not match.
// Spec: wots_c_pubkey_from_sig.

// Signature layout: counter (2 bytes, big-endian) || 32 chain values (16 bytes each).
func wotsCPubkeyFromSig(sig []byte, digest *[32]byte, pkSeed *Node,
	nodeHeight uint8, nodeIndex uint64) (pk Node, ok bool) {

	if len(sig) != 2+WotsCChainsSize {
		return Node{}, false
	}
	counter := binary.BigEndian.Uint16(sig[0:2])
	indexes, ok := wotsCMapDigest(pkSeed, digest, nodeHeight, nodeIndex, counter)
	if !ok {
		return Node{}, false
	}

	const chainEnd = 1<<WotsCChainBits - 1 // 15
	tips := make([]byte, 0, WotsCChainsSize)
	for i := 0; i < WotsCChainCount; i++ {
		var node Node
		copy(node[:], sig[2+i*NodeSize:2+(i+1)*NodeSize])
		tip := wotsCChainIter(node, uint32(indexes[i]), chainEnd, pkSeed,
			nodeHeight, nodeIndex, uint32(i))
		tips = append(tips, tip[:]...)
	}
	return T_sf(pkSeed, WotsCPkAddr(nodeHeight, nodeIndex), tips), true
}