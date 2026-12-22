mod vg;
use std::env;

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }

/// Deterministic "secret" bytes; top bits cleared so the value is a valid scalar for every curve.
fn sk32(tag: u8) -> [u8; 32] {
    let mut b = [0u8; 32];
    for i in 0..32 { b[i] = (i as u8).wrapping_mul(37).wrapping_add(tag).wrapping_add(11); }
    b[0] &= 0x3f; b
}
fn skn<const N: usize>(tag: u8) -> [u8; N] {
    let mut b = [0u8; N];
    for i in 0..N { b[i] = (i as u8).wrapping_mul(41).wrapping_add(tag).wrapping_add(7); }
    b[0] &= 0x3f; b
}

/// Find `needle` inside the raw memory of `hay` and mark just that region secret.
fn mark_needle<T>(hay: &T, needle: &[u8]) -> bool {
    let p = hay as *const T as *const u8;
    let n = core::mem::size_of::<T>();
    let bytes = unsafe { core::slice::from_raw_parts(p, n) };
    if let Some(off) = bytes.windows(needle.len()).position(|w| w == needle) {
        vg::secret(unsafe { p.add(off) }, needle.len());
        true
    } else { false }
}
fn raw_bytes<T>(v: &T) -> Vec<u8> {
    let p = v as *const T as *const u8;
    unsafe { core::slice::from_raw_parts(p, core::mem::size_of::<T>()) }.to_vec()
}

/// Tiny deterministic RNG (rand_core 0.10) for randomized APIs.
struct Xs(u64);
impl Xs { fn nu64(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 } }
impl rand_core::TryRng for Xs {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> { Ok(self.nu64() as u32) }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> { Ok(self.nu64()) }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> { for c in dest.chunks_mut(8) { let v = self.nu64().to_le_bytes(); c.copy_from_slice(&v[..c.len()]); } Ok(()) }
}
impl rand_core::TryCryptoRng for Xs {}

const MSG32: [u8; 32] = [0xA5; 32];
const MSG64: [u8; 64] = [0x5A; 64];

fn main() {
    let case = env::args().nth(1).unwrap_or_default();
    eprintln!("[harness] case={} valgrind={}", case, vg::running_on_valgrind());
    match case.as_str() {
        // ---------------- controls ----------------
        "control-branch" => {
            // Deliberate secret-dependent branch: must be flagged, proves the method works.
            let s = sk32(0); vg::secret(s.as_ptr(), 32);
            if s[0] & 1 == 1 { println!("odd"); } else { println!("even"); }
        }
        "p256-scalar-invert-vartime" => {
            use p256::Scalar; use elliptic_curve::ff::PrimeField;
            let s = Scalar::from_repr(sk32(1).into()).unwrap(); vg::secret_val(&s);
            let inv = s.invert_vartime().unwrap(); vg::public_val(&inv);
            println!("{}", hex(&inv.to_repr()));
        }
        // ---------------- p256 ----------------
        "p256-scalar-invert" => {
            use p256::Scalar; use elliptic_curve::ff::PrimeField;
            let s = Scalar::from_repr(sk32(1).into()).unwrap(); vg::secret_val(&s);
            let inv = s.invert().unwrap(); vg::public_val(&inv);
            println!("{}", hex(&inv.to_repr()));
        }
        "p256-mul" => {
            use p256::{ProjectivePoint, Scalar}; use elliptic_curve::ff::PrimeField;
            let s = Scalar::from_repr(sk32(2).into()).unwrap(); vg::secret_val(&s);
            let p = ProjectivePoint::GENERATOR * s; let a = p.to_affine(); vg::public_val(&a);
            println!("{}", hex(elliptic_curve::group::GroupEncoding::to_bytes(&a).as_ref()));
        }
        "p256-mulgen" => {
            use p256::{ProjectivePoint, Scalar}; use elliptic_curve::ff::PrimeField; use elliptic_curve::group::Group;
            let s = Scalar::from_repr(sk32(2).into()).unwrap(); vg::secret_val(&s);
            let p = ProjectivePoint::mul_by_generator(&s); let a = p.to_affine(); vg::public_val(&a);
            println!("{}", hex(elliptic_curve::group::GroupEncoding::to_bytes(&a).as_ref()));
        }
        "p256-sign" => {
            use p256::ecdsa::{SigningKey, Signature, signature::hazmat::PrehashSigner};
            let sk = SigningKey::from_bytes(&sk32(3).into()).unwrap(); vg::secret_val(sk.as_nonzero_scalar());
            let sig: Signature = sk.sign_prehash(&MSG32).unwrap(); vg::public_val(&sig);
            println!("{}", hex(&sig.to_bytes()));
        }
        "p256-sign-recoverable" => {
            use p256::ecdsa::SigningKey;
            let sk = SigningKey::from_bytes(&sk32(3).into()).unwrap(); vg::secret_val(sk.as_nonzero_scalar());
            let (sig, rid) = sk.sign_prehash_recoverable(&MSG32); vg::public_val(&sig); vg::public_val(&rid);
            println!("{} rid={:?}", hex(&sig.to_bytes()), rid);
        }
        "p256-ecdh" => {
            use p256::{SecretKey};
            let sk = SecretKey::from_slice(&sk32(4)).unwrap(); let nz = sk.to_nonzero_scalar(); vg::secret_val(&nz);
            let pk = SecretKey::from_slice(&sk32(5)).unwrap().public_key();
            let ss = p256::ecdh::diffie_hellman(&nz, pk.as_affine()); vg::public_slice(ss.raw_secret_bytes());
            println!("{}", hex(ss.raw_secret_bytes()));
        }
        "p256-h2c" => {
            use hash2curve::ExpandMsgXmd;
            let m = sk32(6); vg::secret(m.as_ptr(), 32);
            let p = hash2curve::hash_from_bytes::<p256::NistP256, ExpandMsgXmd<sha2::Sha256>>(&[&m], &[b"QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_"]).unwrap();
            let a = p.to_affine(); vg::public_val(&a);
            println!("{}", hex(elliptic_curve::group::GroupEncoding::to_bytes(&a).as_ref()));
        }
        // ---------------- p224 (fiat backend, p = 1 mod 4) ----------------
        "p224-mul" => {
            use p224::{ProjectivePoint, Scalar}; use elliptic_curve::ff::PrimeField;
            let s = Scalar::from_repr(skn::<28>(2).into()).unwrap(); vg::secret_val(&s);
            let p = ProjectivePoint::GENERATOR * s; let a = p.to_affine(); vg::public_val(&a);
            println!("{}", hex(elliptic_curve::group::GroupEncoding::to_bytes(&a).as_ref()));
        }
        "p224-sign" => {
            use p224::ecdsa::{SigningKey, Signature, signature::hazmat::PrehashSigner};
            let sk = SigningKey::from_bytes(&skn::<28>(3).into()).unwrap(); vg::secret_val(sk.as_nonzero_scalar());
            let sig: Signature = sk.sign_prehash(&MSG32[..28]).unwrap(); vg::public_val(&sig);
            println!("{}", hex(&sig.to_bytes()));
        }
        // ---------------- p521 (fiat loose/tight) ----------------
        "p521-mul" => {
            use p521::{ProjectivePoint, Scalar}; use elliptic_curve::ff::PrimeField;
            let mut b = skn::<66>(2); b[0] = 0; b[1] &= 0x7f;
            let s = Scalar::from_repr(b.into()).unwrap(); vg::secret_val(&s);
            let p = ProjectivePoint::GENERATOR * s; let a = p.to_affine(); vg::public_val(&a);
            println!("{}", hex(elliptic_curve::group::GroupEncoding::to_bytes(&a).as_ref()));
        }
        "p521-mulgen" => {
            use p521::{ProjectivePoint, Scalar}; use elliptic_curve::ff::PrimeField; use elliptic_curve::group::Group;
            let mut b = skn::<66>(2); b[0] = 0; b[1] &= 0x7f;
            let s = Scalar::from_repr(b.into()).unwrap(); vg::secret_val(&s);
            let p = ProjectivePoint::mul_by_generator(&s); let a = p.to_affine(); vg::public_val(&a);
            println!("{}", hex(elliptic_curve::group::GroupEncoding::to_bytes(&a).as_ref()));
        }
        "p521-sign" => {
            use p521::ecdsa::{SigningKey, Signature, signature::hazmat::PrehashSigner};
            let mut b = skn::<66>(3); b[0] = 0; b[1] &= 0x7f;
            let sk = SigningKey::from_bytes(&b.into()).unwrap(); vg::secret_val(sk.as_nonzero_scalar());
            let sig: Signature = sk.sign_prehash(&MSG64).unwrap(); vg::public_val(&sig);
            println!("{}", hex(&sig.to_bytes()));
        }
        "p521-h2c" => {
            use hash2curve::ExpandMsgXmd;
            let m = sk32(6); vg::secret(m.as_ptr(), 32);
            let p = hash2curve::hash_from_bytes::<p521::NistP521, ExpandMsgXmd<sha2::Sha512>>(&[&m], &[b"QUUX-V01-CS02-with-P521_XMD:SHA-512_SSWU_RO_"]).unwrap();
            let a = p.to_affine(); vg::public_val(&a);
            println!("{}", hex(elliptic_curve::group::GroupEncoding::to_bytes(&a).as_ref()));
        }
        // ---------------- k256 ----------------
        "k256-scalar-invert" => {
            use k256::Scalar; use elliptic_curve::ff::PrimeField;
            let s = Scalar::from_repr(sk32(1).into()).unwrap(); vg::secret_val(&s);
            let inv = s.invert().unwrap(); vg::public_val(&inv);
            println!("{}", hex(&inv.to_repr()));
        }
        "k256-mul" => {
            use k256::{ProjectivePoint, Scalar}; use elliptic_curve::ff::PrimeField;
            let s = Scalar::from_repr(sk32(2).into()).unwrap(); vg::secret_val(&s);
            let p = ProjectivePoint::GENERATOR * s; let a = p.to_affine(); vg::public_val(&a);
            println!("{}", hex(elliptic_curve::group::GroupEncoding::to_bytes(&a).as_ref()));
        }
        "k256-mulgen" => {
            use k256::{ProjectivePoint, Scalar}; use elliptic_curve::ff::PrimeField; use elliptic_curve::group::Group;
            let s = Scalar::from_repr(sk32(2).into()).unwrap(); vg::secret_val(&s);
            let p = ProjectivePoint::mul_by_generator(&s); let a = p.to_affine(); vg::public_val(&a);
            println!("{}", hex(elliptic_curve::group::GroupEncoding::to_bytes(&a).as_ref()));
        }
        "k256-sign" => {
            use k256::ecdsa::{SigningKey, Signature, signature::hazmat::PrehashSigner};
            let sk = SigningKey::from_bytes(&sk32(3).into()).unwrap(); vg::secret_val(sk.as_nonzero_scalar());
            let sig: Signature = sk.sign_prehash(&MSG32).unwrap(); vg::public_val(&sig);
            println!("{}", hex(&sig.to_bytes()));
        }
        "k256-sign-recoverable" => {
            use k256::ecdsa::SigningKey;
            let sk = SigningKey::from_bytes(&sk32(3).into()).unwrap(); vg::secret_val(sk.as_nonzero_scalar());
            let (sig, rid) = sk.sign_prehash_recoverable(&MSG32); vg::public_val(&sig); vg::public_val(&rid);
            println!("{} rid={:?}", hex(&sig.to_bytes()), rid);
        }
        "k256-schnorr" => {
            use k256::schnorr::SigningKey;
            let sk = SigningKey::from_bytes(&sk32(3).into()).unwrap(); vg::secret_val(sk.as_nonzero_scalar());
            let aux = [0x11u8; 32];
            let sig = sk.sign_raw(&MSG32, &aux).unwrap(); vg::public_val(&sig);
            println!("{}", hex(&sig.to_bytes()));
        }
        "k256-ecdh" => {
            use k256::SecretKey;
            let sk = SecretKey::from_slice(&sk32(4)).unwrap(); let nz = sk.to_nonzero_scalar(); vg::secret_val(&nz);
            let pk = SecretKey::from_slice(&sk32(5)).unwrap().public_key();
            let ss = k256::ecdh::diffie_hellman(&nz, pk.as_affine()); vg::public_slice(ss.raw_secret_bytes());
            println!("{}", hex(ss.raw_secret_bytes()));
        }
        "k256-h2c" => {
            use hash2curve::ExpandMsgXmd;
            let m = sk32(6); vg::secret(m.as_ptr(), 32);
            let p = hash2curve::hash_from_bytes::<k256::Secp256k1, ExpandMsgXmd<sha2::Sha256>>(&[&m], &[b"QUUX-V01-CS02-with-secp256k1_XMD:SHA-256_SSWU_RO_"]).unwrap();
            let a = p.to_affine(); vg::public_val(&a);
            println!("{}", hex(elliptic_curve::group::GroupEncoding::to_bytes(&a).as_ref()));
        }
        // ---------------- brainpool (generic-a formulas, Montgomery backend) ----------------
        "bp256r1-mul" => {
            use bp256::r1::{ProjectivePoint, Scalar}; use elliptic_curve::ff::PrimeField;
            let s = Scalar::from_repr(sk32(2).into()).unwrap(); vg::secret_val(&s);
            let p = ProjectivePoint::GENERATOR * s; let a = p.to_affine(); vg::public_val(&a);
            println!("{}", hex(elliptic_curve::group::GroupEncoding::to_bytes(&a).as_ref()));
        }
        "bp256r1-sign" => {
            use bp256::r1::ecdsa::Signature; type SigningKey = ecdsa::SigningKey<bp256::BrainpoolP256r1>; use signature::hazmat::PrehashSigner;
            let sk = SigningKey::from_bytes(&sk32(3).into()).unwrap(); vg::secret_val(sk.as_nonzero_scalar());
            let sig: Signature = sk.sign_prehash(&MSG32).unwrap(); vg::public_val(&sig);
            println!("{}", hex(&sig.to_bytes()));
        }
        // ---------------- sm2 ----------------
        "sm2-sign" => {
            use sm2::dsa::SigningKey; use signature::Signer;
            let sk = SigningKey::from_bytes("ALICE123@YAHOO.COM", &sk32(3).into()).unwrap();
            // mark the stored secret scalar (and any precomputed secret) by raw-memory needle search
            let needle = raw_bytes(sk.as_nonzero_scalar());
            let found = mark_needle(&sk, &needle); vg::secret_val(sk.as_nonzero_scalar());
            eprintln!("[harness] needle-marked={}", found);
            let sig = sk.sign(&MSG32); vg::public_val(&sig);
            println!("{}", hex(&sig.to_bytes()));
        }
        "sm2-decrypt" => {
            use sm2::pke::{DecryptingKey}; use sm2::SecretKey;
            let sk = SecretKey::from_slice(&sk32(4)).unwrap();
            let needle = raw_bytes(&sk.to_nonzero_scalar());
            let dk = DecryptingKey::new(sk);
            let ct = dk.encrypting_key().encrypt(&mut Xs(0x1234_5678_9abc_def1), b"hello sm2 world, 32 bytes msg!!").unwrap();
            let found = mark_needle(&dk, &needle);
            eprintln!("[harness] needle-marked={}", found);
            let pt = dk.decrypt(&ct).unwrap(); vg::public_slice(&pt);
            println!("{}", String::from_utf8_lossy(&pt));
        }
        // ---------------- ed448 / x448 ----------------
        "ed448-sign" => {
            use ed448_goldilocks::{SigningKey, SecretKey};
            let seed: [u8; 57] = skn::<57>(3);
            let sk = SigningKey::from(&SecretKey::from(seed));
            // mark everything derived from the seed: the whole expanded key struct
            vg::secret_val(&sk);
            let sig = sk.sign_raw(&MSG32); vg::public_val(&sig);
            println!("{}", hex(&sig.to_bytes()));
        }
        "ed448-mul" => {
            use ed448_goldilocks::{EdwardsPoint, EdwardsScalar};
            let b: [u8; 57] = skn::<57>(2);
            let s = EdwardsScalar::from_bytes_mod_order(&b.into()); vg::secret_val(&s);
            let p = &EdwardsPoint::GENERATOR * &s; vg::public_val(&p);
            println!("{}", hex(elliptic_curve::group::GroupEncoding::to_bytes(&p).as_ref()));
        }
        "x448" => {
            let k: [u8; 56] = skn::<56>(4); let u: [u8; 56] = x448::x448(skn::<56>(5), [5u8; 56]).unwrap_or([5u8;56]);
            vg::secret(k.as_ptr(), 56);
            let out = x448::x448(k, u).unwrap(); vg::public_slice(&out);
            println!("{}", hex(&out));
        }

        // ---------------- taint-propagation probes ----------------
        "sm3-taint" => {
            use sm2::elliptic_curve::Group; let _ = sm2::ProjectivePoint::generator(); // keep sm2 linked
            use sha2::Digest as _;
            let m = sk32(9); vg::secret(m.as_ptr(), 32);
            let h = sm3::Sm3::digest(&m);
            if h[0] & 1 == 1 { println!("sm3 odd"); } else { println!("sm3 even"); }  // must be flagged if taint survives SM3
            let h2 = sha2::Sha256::digest(&m);
            if h2[0] & 1 == 1 { println!("sha256 odd"); } else { println!("sha256 even"); }  // control
        }
        "sm2-decrypt-badtag" => {
            use sm2::pke::DecryptingKey; use sm2::SecretKey;
            let sk = SecretKey::from_slice(&sk32(4)).unwrap();
            let needle = raw_bytes(&sk.to_nonzero_scalar());
            let dk = DecryptingKey::new(sk);
            let mut ct = dk.encrypting_key().encrypt(&mut Xs(0x1234_5678_9abc_def1), b"hello sm2 world, 32 bytes msg!!").unwrap();
            let n = ct.len(); ct[n - 1] ^= 0x80; // corrupt the last byte of C2 (mode C1C3C2) -> tag mismatch
            let found = mark_needle(&dk, &needle);
            eprintln!("[harness] needle-marked={}", found);
            let r = dk.decrypt(&ct); println!("decrypt result is_err={}", r.is_err());
        }
        _ => { eprintln!("unknown case"); std::process::exit(2); }
    }
}
