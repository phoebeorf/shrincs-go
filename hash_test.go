package shrincs

import (
	"encoding/hex"
	"reflect"
	"testing"
)

// Expected values were computed with the Python reference (impl/shrincs.py,
// shrincs-bip commit c0cccc6) on the same inputs.

func seq(start, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(start + i)
	}
	return b
}

func mod(n, m int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % m)
	}
	return b
}

func node(b []byte) *Node {
	var n Node
	copy(n[:], b)
	return &n
}

func checkHex(t *testing.T, name string, got []byte, want string) {
	t.Helper()
	if hex.EncodeToString(got) != want {
		t.Errorf("%s = %x, want %s", name, got, want)
	}
}

func TestAddressBytes(t *testing.T) {
	a := WotsTwHashAddr(3, 0x0102030405060708, 9, 10, 11).Bytes()
	checkHex(t, "WotsTwHash", a[:], "03010203040506070800000000090000000a0000000b")
	a = XmssTreeAddr(4, 7, 5, 6).Bytes()
	checkHex(t, "XmssTree", a[:], "04000000000000000702000000000000000500000006")
	a = FxmssTreeAddr(200, 12345).Bytes()
	checkHex(t, "FxmssTree", a[:], "c8000000000000303912000000000000000000000000")
}

func TestTweakableHashes(t *testing.T) {
	pk := node(seq(0, 16))
	m1 := node(seq(16, 16))
	left, right := node(seq(32, 16)), node(seq(48, 16))

	got := F(pk, WotsCHashAddr(5, 17, 3, 9), m1)
	checkHex(t, "F", got[:], "2692d204ad7a7d5fa329468a3e708093")

	got = H(pk, FxmssTreeAddr(6, 2), left, right)
	checkHex(t, "H fxmss", got[:], "a54ebc8e55b1c981ab87e74ab1e769d4")

	got = H(pk, ForsTreeAddr(1, 99, 7, 2, 3), left, right)
	checkHex(t, "H fors", got[:], "80f6f2d34fbb53f28821f8977b11275e")

	got = T_sf(pk, WotsCPkAddr(1, 4), mod(512, 251))
	checkHex(t, "T_sf", got[:], "80dbb253a1407b5be9268dc4f773170b")

	got = T_sl(pk, WotsTwPkAddr(2, 8, 13), mod(560, 253))
	checkHex(t, "T_sl", got[:], "d19f4ce4ce1dfb66ab4dae2dff13bb7e")

	got = T_k(pk, ForsRootsAddr(0, 3, 21), mod(160, 241))
	checkHex(t, "T_k", got[:], "f091b5cb3ae2b79063b435ac56cc749f")

	var digest [32]byte
	copy(digest[:], seq(100, 32))
	got = H_grind(pk, WotsCGrindAddr(1, 4), &digest, 0xBEEF)
	checkHex(t, "H_grind", got[:], "62a276b41ae319f8c924c75755cd718e")
}

func TestMessageDigests(t *testing.T) {
	r := node(seq(16, 16))
	pk := node(seq(0, 16))
	root := node(seq(200, 16))
	msg := []byte("hello shrincs")

	sf := H_msg_sf(r, pk, root, 2, 3, msg)
	checkHex(t, "H_msg_sf", sf[:], "97bd02b519d05254975976c0d421c0a7c7d1e55fd380b7a44ba868236fb7b248")

	sl := H_msg_sl(r, pk, root, msg)
	checkHex(t, "H_msg_sl", sl[:], "ba621fb9994ae336b5081e47c9ae3fe969ad30bda07cad06943823cdaea132ea")
}

func TestBase2b(t *testing.T) {
	x := []byte{0xAB, 0xCD, 0xEF}
	if got, want := base2b(x, 4, 8), []int{10, 11, 12, 13, 14, 15, 0, 0}; !reflect.DeepEqual(got, want) {
		t.Errorf("base2b(4) = %v, want %v", got, want)
	}
	// 27 bits asked from a 24-bit input: the last 3 bits are zero padding.
	if got, want := base2b(x, 9, 3), []int{343, 311, 376}; !reflect.DeepEqual(got, want) {
		t.Errorf("base2b(9) = %v, want %v", got, want)
	}
}