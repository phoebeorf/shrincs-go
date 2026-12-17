package shrincs

import (
	"reflect"
	"testing"
)

// Expected values computed with the Python reference on the same inputs.

func TestWotsTwMessageToIndexes(t *testing.T) {
	got := wotsTwMessageToIndexes(node(seq(16, 16)))
	want := []int{1, 0, 1, 1, 1, 2, 1, 3, 1, 4, 1, 5, 1, 6, 1, 7, 1, 8, 1, 9,
		1, 10, 1, 11, 1, 12, 1, 13, 1, 14, 1, 15, 1, 5, 8}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}

	// Edge cases: all-15 message gives checksum 0, all-0 message gives the
	// maximum checksum 480 = 0x1e0.
	var ones Node
	for i := range ones {
		ones[i] = 0xff
	}
	if got := wotsTwMessageToIndexes(&ones)[32:]; !reflect.DeepEqual(got, []int{0, 0, 0}) {
		t.Errorf("checksum digits for 0xff..: %v", got)
	}
	if got := wotsTwMessageToIndexes(&Node{})[32:]; !reflect.DeepEqual(got, []int{1, 14, 0}) {
		t.Errorf("checksum digits for 0x00..: %v", got)
	}
}

func TestWotsTwChainIter(t *testing.T) {
	got := wotsTwChainIter(*node(seq(16, 16)), 2, 15, node(seq(0, 16)), 1, 77, 5, 33)
	checkHex(t, "wots_tw_chain_iter", got[:], "c08adc5c6f2c386026f31e9384fe3fff")
}

func TestSlhDsaDigestMessage(t *testing.T) {
	fd, tree, leaf := slhDsaDigestMessage(node(seq(16, 16)), node(seq(0, 16)),
		node(seq(200, 16)), []byte("hello shrincs"))
	checkHex(t, "fors digest", fd, "ba621fb9994ae336b5081e47c9ae3fe969")
	if tree != 56652308604 || leaf != 262 {
		t.Errorf("tree index %d, leaf index %d; want 56652308604, 262", tree, leaf)
	}
}