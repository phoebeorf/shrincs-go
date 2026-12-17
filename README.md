# shrincs-go

An independent Go implementation of **SHRINCS signature verification**, following the
[draft SHRINCS BIP](https://github.com/SHRINCS/shrincs-bip) (BIPs PR #2407).

> [!WARNING]
> Experimental research code. SHRINCS is prototype cryptography that still needs peer review.
> Do not use in production.

## Why

- No Go implementation of SHRINCS exists yet, while btcd and lnd, two major Bitcoin codebases, are written in Go.
- An implementation written independently from the spec is a way to review it: wherever the Go code and the Python reference disagree, either the spec is ambiguous or one of them has a bug.
- No public verification benchmarks exist yet for the current BIP version of SHRINCS.

## Status

| Component | Status |
|---|---|
| Parameters | checked against test vectors |
| Stateful verification (FXMSS, WOTS+C) | in progress |
| Stateless verification (SLH-DSA path, FORS) | todo |
| Benchmarks vs BIP340 Schnorr (btcec) | harness ready |

## Usage

```sh
go test ./...                 # test vectors from the Python reference
go test -bench . -benchmem    # SHRINCS verify vs Schnorr verify
```

## Test vectors

`testdata/` holds the vectors from `tools/gen_test_vectors.py` in shrincs-bip. Their SHA-256 matches
the published fingerprints. See [testdata/SOURCE.md](testdata/SOURCE.md) for how to regenerate them.

## Reference numbers

Python reference `shrincs_verify` (`scripts/bench_python.py`), as a starting point:

| Vector | Signature | Python verify |
|---|---|---|
| stateful, ctr 0 | 548 B | 1.81 ms |
| stateful, ctr 2 | 580 B | 1.86 ms |
| stateful, ctr 22 (balanced) | 612 B | 1.84 ms |
| stateful, ctr 64 | 1,575 B | 1.26 ms |
| stateful, ctr 254 | 4,615 B | 2.02 ms |
| stateless | 5,777 B | 7.33 ms |


