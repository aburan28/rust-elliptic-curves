<!--
target repository: RustCrypto/formats
channel: public issue: https://github.com/RustCrypto/formats/issues/new
suggested severity: Low
audit finding ids: A-F2, C-F6, F-F8, A-F1 (root cause)
-->
# sec1: non-standard compact tag 0x05 always accepted; compressed-point parity taken from the last byte (wrong for little-endian field encodings)

**Affected:** `sec1` 0.8.1, `src/point.rs`.

1. `Tag::from_u8` maps `5 => Tag::Compact` unconditionally, and `primeorder` decodes `Coordinates::Compact` regardless of the curve's `COMPACT_POINTS`. `05 || x` decodes to the point with `y = min(y, p - y)`, so every even-`y` point has two valid 33-byte encodings, reachable from `PublicKey::from_sec1_bytes`, `ecdsa::VerifyingKey::from_sec1_bytes` and the fixed-width `GroupEncoding::from_bytes` (`from_bytes(b).to_bytes() != b`). libsecp256k1 and OpenSSL reject `0x05`. This matters wherever raw key bytes are hashed, deduplicated or allow-listed. Fix: make `Compact` opt-in (feature or per-curve flag) and reject it in `GroupEncoding::from_bytes`.

2. `EncodedPoint::from_affine_coordinates(x, y, compress = true)` and `EncodedPoint::compress()` derive the `0x02`/`0x03` tag from `y.as_ref().last() & 1`, i.e. from the last byte of the encoding. That is the parity only for big-endian field encodings; for little-endian ones (RustCrypto `bignp256`) it is bit 248 of `y`, and about half of all compressed points decode to `-P`. Fix: document the big-endian assumption and provide an explicit-tag constructor (e.g. `from_x_and_parity(x, is_odd: Choice)`) so callers with other encodings can supply the parity; the `primeorder` side has a workaround in https://github.com/aburan28/rust-elliptic-curves/pull/2.
