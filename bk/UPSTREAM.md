# Upstream Boundary (`bitcoin-core/secp256k1`)

- **Upstream repository:** `https://github.com/bitcoin-core/secp256k1`
- **Base commit:** `813a75ea98aa5fde3956951114bdab0000e7d66d` (`v0.8.0-144-g813a75e`)
- **Upstream files modified:** none under `src/` or `include/` (only `.github/workflows/ci.yml` adds hooks invoking `./bk/ci/ci.sh`, `bk\ci\ci_win.bat`, and C++ checks for `bk/include/*.h`).

## Reused Directly from `../src` (Unmodified)

`bk/src` includes these upstream headers directly via `-I../src`:

- `src/assumptions.h`
- `src/checkmem.h`
- `src/hash.h`, `src/hash_impl.h`
- `src/hsort_impl.h`
- `src/int128.h`, `src/int128_impl.h`, `src/int128_native_impl.h`, `src/int128_struct_impl.h`
- `src/scratch_impl.h`
- `src/selftest.h`
- `src/util.h`, `src/util_local_visibility.h`

## Curve-Parameterized / Adapted Files in `bk/src`

These files were originally derived from upstream `v0.8.0` (`6e2c8bc`) and
adapted for `bk383` (`L = 48`) and `bk511` (`L = 64`), with selected post-0.8.0
fixes (`memcmp` migration, `STATIC_ASSERT` placement, Silent Payments empty
input/output handling, SHA-256 override security docs, `fe_half` docs) synced
to `813a75e`:

| `bk/src` path | Upstream counterpart |
|---|---|
| `bk_impl.h`, `bk383.c`, `bk511.c` | `src/secp256k1.c` |
| `field*.h`, `curves/*_field_mul.h` | `src/field*.h` |
| `scalar*.h` | `src/scalar*.h` |
| `modinv64*.h`, `modinv32*.h` | `src/modinv64*.h`, `src/modinv32*.h` |
| `group*.h` | `src/group*.h` |
| `ecmult*.h`, `precompute*.c`, `precomputed_*.c` | `src/ecmult*.h`, `src/precompute*.c`, `src/precomputed_*.c` |
| `eckey*.h`, `ecdsa*.h`, `scratch.h` | `src/eckey*.h`, `src/ecdsa*.h`, `src/scratch.h` |
| `modules/{ecdh,recovery,extrakeys,schnorrsig,musig,ellswift,silentpayments}/` | `src/modules/*/` |
| `tests.c`, `test_verify.c`, `tests_exhaustive.c`, `ctime_tests.c` | `src/tests.c`, `src/tests_exhaustive.c`, `src/ctime_tests.c` |
