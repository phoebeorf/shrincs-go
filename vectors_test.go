package shrincs

import (
	"encoding/csv"
	"encoding/hex"
	"os"
	"testing"
)

// vector is one row of testdata/signatures_valid.csv, made by
// tools/gen_test_vectors.py in shrincs-bip.
type vector struct {
	Name      string
	PubKey    []byte
	Message   []byte
	Ctx       []byte
	Signature []byte
	Stateless bool
}

func loadVectors(tb testing.TB) []vector {
	tb.Helper()
	fh, err := os.Open("testdata/signatures_valid.csv")
	if err != nil {
		tb.Fatal(err)
	}
	defer fh.Close()
	rows, err := csv.NewReader(fh).ReadAll()
	if err != nil {
		tb.Fatal(err)
	}
	col := map[string]int{}
	for i, name := range rows[0] {
		col[name] = i
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			tb.Fatal(err)
		}
		return b
	}
	var vs []vector
	for _, r := range rows[1:] {
		ctr := r[col["state_ctr"]]
		name := "stateless"
		if ctr != "" {
			name = "stateful_ctr" + ctr
		}
		vs = append(vs, vector{
			Name:      name,
			PubKey:    unhex(r[col["pubkey"]]),
			Message:   unhex(r[col["message"]]),
			Ctx:       unhex(r[col["ctx"]]),
			Signature: unhex(r[col["signature"]]),
			Stateless: ctr == "",
		})
	}
	return vs
}

func TestVerifyValidVectors(t *testing.T) {
	for _, v := range loadVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			if !Verify(v.Message, v.Signature, v.Ctx, v.PubKey) {
				t.Fatal("valid signature rejected")
			}
		})
	}
}

// TestVerifyRejectsTampering changes one thing at a time in each valid
// signature and expects Verify to reject it.
func TestVerifyRejectsTampering(t *testing.T) {
	for _, v := range loadVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			if !Verify(v.Message, v.Signature, v.Ctx, v.PubKey) {
				t.Skip("valid vector not accepted yet")
			}
			for i := 1; i < len(v.Signature); i += 37 {
				sig := append([]byte(nil), v.Signature...)
				sig[i] ^= 0x01
				if Verify(v.Message, sig, v.Ctx, v.PubKey) {
					t.Errorf("accepted signature with byte %d flipped", i)
				}
			}
			msg := append(append([]byte(nil), v.Message...), 0x00)
			if Verify(msg, v.Signature, v.Ctx, v.PubKey) {
				t.Error("accepted a different message")
			}
			ctx := append(append([]byte(nil), v.Ctx...), 0x00)
			if Verify(v.Message, v.Signature, ctx, v.PubKey) {
				t.Error("accepted a different context")
			}
			if Verify(v.Message, v.Signature[:len(v.Signature)-1], v.Ctx, v.PubKey) {
				t.Error("accepted a truncated signature")
			}
			pk := append([]byte(nil), v.PubKey...)
			pk[40] ^= 0x01
			if Verify(v.Message, v.Signature, v.Ctx, pk) {
				t.Error("accepted under a different public key")
			}
		})
	}
}