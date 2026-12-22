#[cfg(feature = "alloc")]
use alloc::{vec, vec::Vec};
use core::fmt::{self, Debug};
#[cfg(all(feature = "alloc", feature = "der"))]
use der::Decode;
use elliptic_curve::{
    CurveArithmetic, CurveGroup, Error, Result,
    sec1::{Coordinates, ModulusSize, ToSec1Point},
    subtle::{Choice, ConstantTimeEq},
    zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing},
};
use sm3::digest::{Digest, FixedOutputReset, Output, Update};

use crate::{
    FieldBytes, NonZeroScalar, PublicKey, SecretKey,
    pke::{Cipher, EncryptingKey, Mode},
};

/// Represents a decryption key used for decrypting messages using elliptic curve cryptography.
#[derive(Clone)]
pub struct DecryptingKey {
    secret_scalar: NonZeroScalar,
    encrypting_key: EncryptingKey,
    #[allow(unused)]
    mode: Mode,
}

impl DecryptingKey {
    /// Creates a new `DecryptingKey` from a `SecretKey` with the default decryption mode (`C1C3C2`).
    pub fn new(secret_key: SecretKey) -> Self {
        Self::new_with_mode(secret_key.to_nonzero_scalar(), Default::default())
    }

    /// Creates a new `DecryptingKey` from a non-zero scalar and sets the decryption mode.
    pub fn new_with_mode(secret_scalar: NonZeroScalar, mode: Mode) -> Self {
        Self {
            secret_scalar,
            encrypting_key: EncryptingKey::new_with_mode(
                PublicKey::from_secret_scalar(&secret_scalar),
                mode,
            ),
            mode,
        }
    }

    /// Parse signing key from big endian-encoded bytes.
    pub fn from_bytes(bytes: &FieldBytes) -> Result<Self> {
        Self::from_slice(bytes)
    }

    /// Parse signing key from big endian-encoded byte slice containing a secret
    /// scalar value.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let secret_scalar = NonZeroScalar::try_from(slice).map_err(|_| Error)?;
        Self::from_nonzero_scalar(secret_scalar)
    }

    /// Create a signing key from a non-zero scalar.
    pub fn from_nonzero_scalar(secret_scalar: NonZeroScalar) -> Result<Self> {
        Ok(Self::new_with_mode(secret_scalar, Default::default()))
    }

    /// Serialize as bytes.
    pub fn to_bytes(&self) -> FieldBytes {
        self.secret_scalar.to_bytes()
    }

    /// Borrow the secret [`NonZeroScalar`] value for this key.
    ///
    /// # ⚠️ Warning
    ///
    /// This value is key material.
    ///
    /// Please treat it with the care it deserves!
    pub fn as_nonzero_scalar(&self) -> &NonZeroScalar {
        &self.secret_scalar
    }

    /// Get the [`EncryptingKey`] which corresponds to this [`DecryptingKey`].
    pub fn encrypting_key(&self) -> &EncryptingKey {
        &self.encrypting_key
    }

    /// Decrypts a ciphertext in-place using the default digest algorithm (`Sm3`).
    #[cfg(feature = "alloc")]
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.decrypt_digest::<sm3::Sm3>(ciphertext)
    }

    /// Decrypts a ciphertext in-place using the specified digest algorithm.
    #[cfg(feature = "alloc")]
    pub fn decrypt_digest<D>(&self, ciphertext: &[u8]) -> Result<Vec<u8>>
    where
        D: Digest + FixedOutputReset,
    {
        let cipher = Cipher::<crate::Sm2, D>::from_slice(ciphertext, self.mode)?;
        self.decrypt_cipher(&cipher)
    }

    /// Decrypts a ciphertext in-place from ASN.1 format using the default digest algorithm (`Sm3`).
    #[cfg(all(feature = "alloc", feature = "der"))]
    pub fn decrypt_der(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.decrypt_der_digest::<sm3::Sm3>(ciphertext)
    }

    /// Decrypts a ciphertext in-place from ASN.1 format using the specified digest algorithm.
    #[cfg(all(feature = "alloc", feature = "der"))]
    pub fn decrypt_der_digest<D>(&self, ciphertext: &[u8]) -> Result<Vec<u8>>
    where
        D: Digest + FixedOutputReset,
    {
        let cipher = Cipher::<crate::Sm2, D>::from_der(ciphertext)
            .map_err(elliptic_curve::pkcs8::Error::from)?;
        self.decrypt_cipher(&cipher)
    }

    /// Decrypts a message using a specified digest algorithm from a `Cipher` object.
    #[cfg(feature = "alloc")]
    pub fn decrypt_cipher<'a, D>(&self, cipher: &Cipher<'a, crate::Sm2, D>) -> Result<Vec<u8>>
    where
        D: Digest + FixedOutputReset,
    {
        let mut buf = vec![0; cipher.c2.len()];
        let _size = self.decrypt_cipher_with_buf::<D>(cipher, &mut buf)?;
        Ok(buf)
    }

    /// Decrypts a message using a specified digest algorithm from a `Cipher` object,   
    /// storing the plaintext in the provided buffer and returning the number of bytes written.
    pub fn decrypt_cipher_with_buf<'a, D>(
        &self,
        cipher: &Cipher<'a, crate::Sm2, D>,
        buf: &mut [u8],
    ) -> Result<usize>
    where
        D: Digest + FixedOutputReset,
    {
        decrypt::<crate::Sm2, D>(&self.secret_scalar, cipher, buf)
    }
}

//
// Other trait impls
//

impl Drop for DecryptingKey {
    fn drop(&mut self) {
        self.secret_scalar.zeroize();
    }
}

impl ZeroizeOnDrop for DecryptingKey {}

impl AsRef<EncryptingKey> for DecryptingKey {
    fn as_ref(&self) -> &EncryptingKey {
        &self.encrypting_key
    }
}

impl ConstantTimeEq for DecryptingKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.secret_scalar.ct_eq(&other.secret_scalar)
    }
}

impl Debug for DecryptingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptingKey")
            .field("encrypting_key", &self.encrypting_key())
            .finish_non_exhaustive()
    }
}

/// Constant-time comparison
impl Eq for DecryptingKey {}
impl PartialEq for DecryptingKey {
    fn eq(&self, other: &DecryptingKey) -> bool {
        self.ct_eq(other).into()
    }
}

fn decrypt<C, D>(
    secret_scalar: &C::Scalar,
    cipher: &Cipher<'_, C, D>,
    out: &mut [u8],
) -> Result<usize>
where
    C: CurveArithmetic,
    D: FixedOutputReset + Digest,
    C::FieldBytesSize: ModulusSize,
    C::AffinePoint: ToSec1Point<C>,
{
    // An empty `C2` is rejected, as encryption never produces one
    if cipher.c2.is_empty() || out.len() < cipher.c2.len() {
        return Err(Error);
    }
    let out = &mut out[..cipher.c2.len()];

    let mut digest = D::new();

    // B3: compute [𝑑𝐵]𝐶1 = (𝑥2, 𝑦2)
    let c1_point =
        Zeroizing::new((C::ProjectivePoint::from(cipher.c1) * secret_scalar).to_affine());

    #[cfg(feature = "alloc")]
    let c2 = &cipher.c2;
    #[cfg(not(feature = "alloc"))]
    let c2 = cipher.c2;

    // B4: compute 𝑡 = 𝐾𝐷𝐹(𝑥2 ∥ 𝑦2, 𝑘𝑙𝑒𝑛)
    // B5: get 𝐶2 from 𝐶 and compute 𝑀′ = 𝐶2 ⊕ t
    let t_nonzero = crate::pke::kdf::<D, C>(&mut digest, *c1_point, c2, out)?;

    // compute 𝑢 = 𝐻𝑎𝑠ℎ(𝑥2 ∥ 𝑀′∥ 𝑦2).
    let mut u = Output::<D>::default();
    let encode_point = Zeroizing::new(c1_point.to_sec1_point(false));
    let (x, y) = match encode_point.coordinates() {
        Coordinates::Uncompressed { x, y } => (x, y),
        _ => unreachable!(),
    };
    Update::update(&mut digest, x);
    Update::update(&mut digest, out);
    Update::update(&mut digest, y);
    FixedOutputReset::finalize_into_reset(&mut digest, &mut u);

    // If 𝑡 is all zeros (B4) or 𝑢 ≠ 𝐶3, output “ERROR” and exit.
    // Do not leave unverified plaintext in the caller's buffer.
    let c3_matches = cipher.c3.as_slice().ct_eq(u.as_slice());
    if !bool::from(c3_matches & t_nonzero) {
        out.fill(0);
        return Err(Error);
    }

    Ok(out.len())
}

#[cfg(test)]
mod tests {
    use super::{DecryptingKey, Mode};
    use crate::{NonZeroScalar, ProjectivePoint, Scalar, Sm2, pke::Cipher};
    use elliptic_curve::{Group, point::AffineCoordinates, sec1::ToSec1Point};
    use sm3::{Digest, Sm3, digest::Output};

    fn decrypting_key() -> DecryptingKey {
        let d = NonZeroScalar::new(Scalar::from(0x0123_4567_89ab_cdef_u64)).unwrap();
        DecryptingKey::new_with_mode(d, Mode::C1C3C2)
    }

    /// Build a `C1 || C3 || C2` ciphertext of `msg` using the ephemeral scalar `k`.
    ///
    /// Returns the ciphertext, its length, and whether the KDF output `t` was all zeros.
    fn encrypt_with_k(dk: &DecryptingKey, k: u64, msg: &[u8]) -> ([u8; 128], usize, bool) {
        let k = Scalar::from(k);
        let c1 = ProjectivePoint::mul_by_generator(&k)
            .to_affine()
            .to_sec1_point(false);
        let kpb = (ProjectivePoint::from(*dk.encrypting_key().as_affine()) * k).to_affine();

        let c2_start = c1.len() + 32;
        let len = c2_start + msg.len();
        let mut ct = [0u8; 128];
        ct[..c1.len()].copy_from_slice(c1.as_bytes());

        let t_is_zero = if msg.is_empty() {
            false
        } else {
            let mut hasher = Sm3::new();
            let c2 = &mut ct[c2_start..len];
            crate::pke::kdf::<Sm3, Sm2>(&mut hasher, kpb, msg, c2).unwrap();
            c2 == msg
        };

        let c3: Output<Sm3> = Sm3::new()
            .chain_update(kpb.x())
            .chain_update(msg)
            .chain_update(kpb.y())
            .finalize();
        ct[c1.len()..c2_start].copy_from_slice(&c3);

        (ct, len, t_is_zero)
    }

    fn decrypt(dk: &DecryptingKey, ct: &[u8], buf: &mut [u8]) -> elliptic_curve::Result<usize> {
        let cipher = Cipher::<Sm2, Sm3>::from_slice(ct, Mode::C1C3C2)?;
        dk.decrypt_cipher_with_buf::<Sm3>(&cipher, buf)
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn debug_does_not_leak_secret_scalar() {
        use alloc::format;

        let dk = decrypting_key();
        let mut hex = [0u8; 64];
        for (i, byte) in dk.to_bytes().iter().enumerate() {
            const DIGITS: &[u8; 16] = b"0123456789abcdef";
            hex[2 * i] = DIGITS[usize::from(byte >> 4)];
            hex[2 * i + 1] = DIGITS[usize::from(byte & 0xf)];
        }
        let hex = core::str::from_utf8(&hex).unwrap();

        let debug = format!("{dk:?}").to_lowercase();
        assert!(!debug.contains(hex));
        assert!(!debug.contains("private_key"));
    }

    #[test]
    fn rejects_empty_c2() {
        let dk = decrypting_key();
        let (ct, len, _) = encrypt_with_k(&dk, 7, &[]);
        assert!(decrypt(&dk, &ct[..len], &mut []).is_err());
    }

    #[test]
    fn rejects_all_zero_kdf_output() {
        let dk = decrypting_key();
        let msg = [0x41];
        let mut buf = [0xff];

        // Sanity check the ciphertext construction with a non-zero `t`
        let (ct, len, t_is_zero) = encrypt_with_k(&dk, 1, &msg);
        assert!(!t_is_zero);
        assert_eq!(decrypt(&dk, &ct[..len], &mut buf), Ok(1));
        assert_eq!(buf, msg);

        // A one byte `t` is zero for about one in 256 values of `k`
        let (ct, len, _) = (2..10_000)
            .map(|k| encrypt_with_k(&dk, k, &msg))
            .find(|(_, _, t_is_zero)| *t_is_zero)
            .unwrap();
        assert!(decrypt(&dk, &ct[..len], &mut buf).is_err());
        assert_eq!(buf, [0]);
    }
}
