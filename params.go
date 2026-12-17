// Package shrincs is an independent Go implementation of SHRINCS signature 
// verification, following the draft BIP at github.com/SHRINCS/shrincs-bip. 
 
//WARNING: experimental research code. SHRINCS itself is prototype 
// cryptography. Do not use in production. 
package shrincs

// Parameters, copied from impl/shrincs.py in shrincs-bip (commit c0cccc6). 
// TestParams checks the derived sizes against the test vectors. 
const ( 
	NodeSize = 16 // every hash node / chain value is 16 bytes
	
	WotsCChainBits  = 4
	WotsTwChainBits = 4
	SphxLayerCount  = 5
	SphxXmssHeight  = 9
	SphxForsHeight  = 13
	SphxForsCount   = 10
	FxmssHeight     = 255
	BxmssMaxDepth   = 32
	FxmssIndexBits  = 32

	WotsTwChainCount1 = 32
	WotsTwChainCount2 = 3
	WotsTwChainCount  = WotsTwChainCount1 + WotsTwChainCount2 // 35
	WotsTwChainsSize  = WotsTwChainCount * NodeSize           // 560
	WotsCChainCount   = 32
	WotsCChainsSize   = WotsCChainCount * NodeSize // 512
	WotsCConstantSum  = 240

	SphxXmssSignatureSize  = WotsTwChainsSize + NodeSize*SphxXmssHeight // 704
	HypertreeSignatureSize = SphxLayerCount * SphxXmssSignatureSize     // 3520

	FxmssSignatureSizeMin = 2 + WotsCChainsSize + NodeSize             // 530
	FxmssSignatureSizeMax = 2 + WotsCChainsSize + NodeSize*FxmssHeight // 4594

	SFSignatureSizeMin = 1 + 16 + 1 + FxmssSignatureSizeMin                    // 548
	SFSignatureSizeMax = 1 + 16 + (FxmssIndexBits+7)/8 + FxmssSignatureSizeMax // 4615

	ForsDigestSize          = (SphxForsCount*SphxForsHeight + 7) / 8          // 17
	ForsSignatureSize       = NodeSize * SphxForsCount * (SphxForsHeight + 1) // 2240
	SphxTreeIndexBits       = SphxXmssHeight * (SphxLayerCount - 1)           // 36
	SphxDigestTreeIndexSize = 5
	SphxDigestLeafIndexSize = 2
	SphxDigestPrefixSize    = 24
	SphxSignatureSize       = 16 + ForsSignatureSize + HypertreeSignatureSize // 5776
	SLSignatureSize         = 1 + SphxSignatureSize                           // 5777

	PubKeySize = 48
	SecKeySize = 82
)

// FXMSS tree shapes. 
const ( 
	FxmssShapeUnbalanced = 0 
	FxmssShapeBalanced = 1 
)

// Address types (domain separation for the tweakable hash functions). 
const ( 
	SLWotsTwHash = 0 
	SLWotsTwPk = 1 
	SLXmssTree = 2 
	SLForsTree = 3 
	SLForsRoots = 4 
	SLWotsTwPrf = 5 
	SLForsPrf = 6 
	SFWotsCHash = 16 
	SFWotsCPk = 17 
	SFFxmssTree = 18 
	SFWotsCPrf = 21 
	SFWotsCGrind = 22 
)