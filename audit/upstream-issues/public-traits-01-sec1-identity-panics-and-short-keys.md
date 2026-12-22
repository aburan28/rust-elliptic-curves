<!--
target repository: RustCrypto/traits
channel: public issue: https://github.com/RustCrypto/traits/issues/new
suggested severity: Low
audit finding ids: A-F4, F-F6
-->
# elliptic-curve: to_compressed_point/to_uncompressed_point panic on the identity; SecretKey::from_slice accepts short keys

**Affected:** `elliptic-curve` 0.14.3.

1. `src/sec1.rs` (`to_compressed_point`, `to_uncompressed_point`): `ret.copy_from_slice(self.to_sec1_point(true).as_bytes())` copies the 1-byte identity encoding into a 33/65-byte buffer and panics. Reachable when an application deserialises an `AffinePoint`/`ProjectivePoint` (identity allowed) or sums points a peer can cancel to `O`, then re-encodes. `GroupEncoding::to_bytes` handles the identity correctly. Fix: copy into `ret[..encoded.len()]`.

2. `src/secret_key.rs` (`SecretKey::from_slice`, ~lines 164-181) accepts 24-byte keys on P-384/P-521 and left-pads them (a 192-bit scalar at ~96-bit security); `SigningKey::from_slice` documents a length error but accepts 24 bytes for P-256 too. Fix: require the exact field length (or at least `>= FieldBytesSize - 8`).
