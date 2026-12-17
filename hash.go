package shrincs

import ( 
	"crypto/sha256" 
	"encoding/binary" 
)

// Node is a 16-byte hash: every chain value, tree node and root in SHRINCS. 
type Node = [16]byte

// --------------------------------------------------------------------------- 
// ADRS (spec: "ADRS") 
// ---------------------------------------------------------------------------

// Address is the 22-byte tweak given to every tweakable hash call, so that no 
// two hash calls anywhere in the scheme share the same input.  
// byte 0 Height layer (stateless) or node height (stateful) 
// bytes 1..8 Index tree address (stateless) or node index (stateful) 
// byte 9 Type one of the SL_* / SF_* constants 
// bytes 10..21 W1, W2, W3 payload, meaning depends on Type 

//  All integers are big-endian. 
type Address struct { 
	Height uint8 
	Index uint64 
	Type uint8 
	W1, W2, W3 uint32 
}

// Bytes serializes the address to its 22-byte form. 
func (a Address) Bytes() [22]byte { 
	var b [22]byte 
	b[0] = a.Height 
	binary.BigEndian.PutUint64(b[1:9], a.Index) 
	b[9] = a.Type 
	binary.BigEndian.PutUint32(b[10:14], a.W1) 
	binary.BigEndian.PutUint32(b[14:18], a.W2) 
	binary.BigEndian.PutUint32(b[18:22], a.W3) 
	return b 
}

// Constructors, one per address type the verifier needs. Each fills only the 
// payload words that the "ADRS Payloads" table gives meaning to; the rest 
// stay zero.

// Stateless path.

func WotsTwHashAddr(layer uint8, tree uint64, keypair, chain, hash uint32) Address { 
	return Address{Height: layer, Index: tree, Type: SLWotsTwHash, W1: keypair, W2: chain, W3: hash} 
}

func WotsTwPkAddr(layer uint8, tree uint64, keypair uint32) Address {
	return Address{Height: layer, Index: tree, Type: SLWotsTwPk, W1: keypair} 
}

func XmssTreeAddr(layer uint8, tree uint64, treeHeight, treeIndex uint32) Address { 
	return Address{Height: layer, Index: tree, Type: SLXmssTree, W2: treeHeight, W3: treeIndex} 
}

func ForsTreeAddr(layer uint8, tree uint64, keypair, treeHeight, treeIndex uint32) Address { 
	return Address{Height: layer, Index: tree, Type: SLForsTree, W1: keypair, W2: treeHeight, W3: treeIndex} 
}

func ForsRootsAddr(layer uint8, tree uint64, keypair uint32) Address { 
	return Address{Height: layer, Index: tree, Type: SLForsRoots, W1: keypair} 
}

// Stateful path. Height and Index locate a node in the FXMSS tree.

func WotsCHashAddr(height uint8, index uint64, chain, hash uint32) Address { 
	return Address{Height: height, Index: index, Type: SFWotsCHash, W2: chain, W3: hash} 
}

func WotsCPkAddr(height uint8, index uint64) Address { 
	return Address{Height: height, Index: index, Type: SFWotsCPk} 
}

func WotsCGrindAddr(height uint8, index uint64) Address { 
	return Address{Height: height, Index: index, Type: SFWotsCGrind} 
}

func FxmssTreeAddr(height uint8, index uint64) Address { 
	return Address{Height: height, Index: index, Type: SFFxmssTree} 
}

// --------------------------------------------------------------------------- 
// Tweakable hash functions (spec: "Tweakable Hash Functions") 
// ---------------------------------------------------------------------------

// thash is the shared shape of F, H, T_sf, T_sl and T_k: 
 
// sha256(pk_seed || zeros(48) || ADRS || input)[:16] 

// pk_seed plus 48 zero bytes is exactly one 64-byte SHA-256 block. The spec's 
// implementation notes suggest caching the hash state after that block (the 
//  "midstate"), which roughly doubles speed. That is a later optimization; 
//  this version just hashes everything. 
func thash(pkSeed *Node, adrs Address, input []byte) Node { 
	h := sha256.New() 
	h.Write(pkSeed[:]) 
	h.Write(make([]byte, 48)) 
	ab := adrs.Bytes() 
	h.Write(ab[:]) 
	h.Write(input) 
	var sum [32]byte 
	h.Sum(sum[:0]) 
	var out Node 
	copy(out[:], sum[:16]) 
	return out 
}

// F hashes one 16-byte value: one step along a Winternitz chain, or a FORS leaf. 
func F(pkSeed *Node, adrs Address, m1 *Node) Node { 
	return thash(pkSeed, adrs, m1[:]) 
}

// H combines two 16-byte Merkle children into their parent.
func H(pkSeed *Node, adrs Address, left, right *Node) Node { 
	var m2 [32]byte 
	copy(m2[:16], left[:]) 
	copy(m2[16:], right[:]) 
	return thash(pkSeed, adrs, m2[:]) 
}

// T_sf compresses the WOTS_C_CHAIN_COUNT chain tips of a WOTS+C public key. 
func T_sf(pkSeed *Node, adrs Address, tips []byte) Node { 
	if len(tips) != WotsCChainsSize { 
		panic("T_sf: wrong input length") 
	} 
	return thash(pkSeed, adrs, tips) 
}

// T_sl compresses the WOTS_TW_CHAIN_COUNT chain tips of a WOTS-TW public key. 
func T_sl(pkSeed *Node, adrs Address, tips []byte) Node { 
	if len(tips) != WotsTwChainsSize { 
		panic("T_sl: wrong input length") 
	} 
	return thash(pkSeed, adrs, tips) 
}

// T_k compresses the SPHX_FORS_COUNT FORS tree roots. 
func T_k(pkSeed *Node, adrs Address, roots []byte) Node { 
	if len(roots) != SphxForsCount*NodeSize { 
		panic("T_k: wrong input length") 
	} 
	return thash(pkSeed, adrs, roots) 
}

// H_grind hashes a 32-byte digest and a 16-bit grinding counter for WOTS+C.
// Only the first 10 bytes of the address are used, and 8 zero bytes go before 
// the counter, so the whole input fits in one compression after the cached 
// pk_seed block. 
func H_grind(pkSeed *Node, adrs Address, digest *[32]byte, counter uint16) Node { 
	ab := adrs.Bytes() 
	var in [10 + 32 + 8 + 2]byte 
	copy(in[:10], ab[:10]) 
	copy(in[10:42], digest[:]) 
	binary.BigEndian.PutUint16(in[50:], counter) 
	h := sha256.New() 
	h.Write(pkSeed[:]) 
	h.Write(make([]byte, 48)) 
	h.Write(in[:]) 
	var sum [32]byte 
	h.Sum(sum[:0]) 
	var out Node 
	copy(out[:], sum[:16]) 
	return out 
}

// --------------------------------------------------------------------------- 
// Message digest functions (spec: "Message Digest Functions") 
// ---------------------------------------------------------------------------

// H_msg_sf is the stateful-path message digest:
// leaf = height (1 byte) || index (8 bytes) 
// inner = sha256(R || pk_seed || sf_root || leaf || M)
// out = sha256(R || pk_seed || inner || leaf) 

// The index is a 32-bit value but takes 8 bytes, to match the stateful 
// address prefix. 
func H_msg_sf(r, pkSeed, sfRoot *Node, leafHeight uint8, leafIndex uint32, msg []byte) [32]byte { 
	var leaf [9]byte 
	leaf[0] = leafHeight 
	binary.BigEndian.PutUint64(leaf[1:], uint64(leafIndex))
	
	h := sha256.New()
	h.Write(r[:])
	h.Write(pkSeed[:])
	h.Write(sfRoot[:])
	h.Write(leaf[:])
	h.Write(msg)
	var inner [32]byte
	h.Sum(inner[:0])

	h.Reset()
	h.Write(r[:])
	h.Write(pkSeed[:])
	h.Write(inner[:])
	h.Write(leaf[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// H_msg_sl is the stateless-path message digest. It matches the first 
// MGF1-SHA-256 block of FIPS-205 H_msg, hence the 4 trailing zero bytes: 

// inner = sha256(R || pk_seed || sl_root || M) 
// out = sha256(R || pk_seed || inner || zeros(4)) 
func H_msg_sl(r, pkSeed, slRoot *Node, msg []byte) [32]byte { 
	h := sha256.New() 
	h.Write(r[:]) 
	h.Write(pkSeed[:]) 
	h.Write(slRoot[:]) 
	h.Write(msg) 
	var inner [32]byte 
	h.Sum(inner[:0])

	h.Reset()
	h.Write(r[:])
	h.Write(pkSeed[:])
	h.Write(inner[:])
	h.Write(make([]byte, 4))
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// --------------------------------------------------------------------------- 
// Utilities (spec: "Utilities") 
// ---------------------------------------------------------------------------

// base2b splits x into outLen groups of b bits, most significant first. If x 
// runs out, the missing trailing bits count as zero. Valid for b <= 32. 
func base2b(x []byte, b, outLen int) []int { 
	out := make([]int, outLen) 
	j := 0 // bytes read from x 
	bits := 0 // bits held in total 
	var total uint64 // bit accumulator, never holds more than b+7 bits 
	for i := range out { 
		for bits < b { 
			var next byte 
			if j < len(x) { 
				next = x[j] 
			} 
			total = total<<8 | uint64(next) 
			j++ 
			bits += 8 
		} 
		bits -= b 
		out[i] = int(total >> bits) 
		total &= 1<<bits - 1 
	} 
	return out 
}


