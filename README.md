# shrincs-go
 
An independent Go implementation of **SHRINCS signature verification**, following the
[draft SHRINCS BIP](https://github.com/SHRINCS/shrincs-bip) (BIPs PR #2407).
 
> [!WARNING]
> Experimental research code. SHRINCS is prototype cryptography that still needs peer review.
> Do not use in production.
 
## Why
 
- No other Go implementation of SHRINCS exists yet, while btcd and lnd, two major Bitcoin codebases, are written in Go.
- An implementation written independently from the spec is a way to review it: wherever the Go code and the Python reference disagree, either the spec is ambiguous or one of them has a bug.
- No public verification benchmarks exist yet for the current BIP version of SHRINCS.
 
## Status
 
| Component | Status |
|---|---|
| Stateful verification (WOTS+C, FXMSS) | all test vectors pass |
| Stateless verification (WOTS-TW, XMSS hypertree, FORS) | all test vectors pass |
| Rejection of tampered signatures, messages, contexts and keys | tested |
| Benchmarks vs BIP340 Schnorr (btcec) | see below |
| Key generation and signing | not planned |
 
All 6 valid-signature vectors from the reference implementation verify, and no disagreement with
the spec or the Python reference has been found so far.
 
## Usage
 
```go
ok := shrincs.Verify(message, signature, ctx, pubkey)
```
 
```sh
go test ./...                              # unit tests and test vectors
go test -run xxx -bench . -benchmem        # SHRINCS verify vs Schnorr verify
```
 
## Test vectors
 
`testdata/` holds the vectors produced by `python3 -m tools.gen_test_vectors` in
[shrincs-bip](https://github.com/SHRINCS/shrincs-bip). The SHA-256 of each CSV matches the
`.csv.fp` fingerprint published upstream.
 
## Benchmarks
 
Verification time, median of 5 runs (`go test -bench . -count 5`), Go 1.27.5,
Intel Core Ultra 9 285H, Linux (WSL2). Schnorr is BIP340 verification with
[btcec](https://github.com/btcsuite/btcd/tree/master/btcec), the library btcd uses.
 
| Signature | Size | Python reference | Go (this repo) | vs Schnorr (Go) |
|---|---|---|---|---|
| stateful, counter 0 | 548 B | 1.81 ms | **29.6 µs** | 4.4× faster |
| stateful, counter 2 | 580 B | 1.86 ms | 30.4 µs | 4.2× faster |
| stateful, counter 22 (balanced tree) | 612 B | 1.84 ms | 30.5 µs | 4.2× faster |
| stateful, counter 64 | 1,575 B | 1.26 ms | 39.2 µs | 3.3× faster |
| stateful, counter 254 | 4,615 B | 2.02 ms | 62.2 µs | 2.1× faster |
| stateless | 5,777 B | 7.33 ms | 206 µs | 1.6× slower |
| **Schnorr (btcec)** | 64 B | | **129 µs** | |
 
The Python numbers are from a different machine and are only a rough reference.
 
Caveats:
 
- This compares Go with Go. Bitcoin Core verifies Schnorr signatures with libsecp256k1 (C), which
  is several times faster than btcec, so these ratios hold for btcd-style Go nodes, not in general.
- The CPU has SHA-NI hardware acceleration, which Go's `crypto/sha256` uses automatically.
  SHRINCS verification is all SHA-256, so it will be slower on CPUs without it.
- Stateful verification time is nearly constant for short signatures because WOTS+C always needs
  exactly 240 chain hashes. It grows with the authentication path for deeper leaves.
 
## Notes
 
- Caching the SHA-256 midstate (spec, "Implementation Notes") gave no measurable speedup in Go in a
  test on an x86-64 CPU with SHA-NI: restoring the state through `crypto/sha256`'s
  `MarshalBinary`/`UnmarshalBinary` costs about as much as the compression it saves. The spec's
  2× would need direct access to the SHA-256 compression function.