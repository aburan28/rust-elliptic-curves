//! PoC: (A) x448 checked API accepts non-canonical encodings of low-order u; (B) raw Montgomery ladder off-by-one.
use x448::{PublicKey, x448, StaticSecret};
use ed448_goldilocks::{MontgomeryPoint, EdwardsScalar};
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
fn main() {
    // p = 2^448 - 2^224 - 1, little-endian
    let mut p = [0xffu8; 56]; p[28] = 0xfe;
    let mut p1 = [0u8; 56]; for i in 28..56 { p1[i] = 0xff; }      // p + 1 = 2^448 - 2^224
    let mut pm1 = p; pm1[0] = 0xfe;                                   // p - 1
    let zero = [0u8; 56]; let mut one = [0u8; 56]; one[0] = 1;
    let allff = [0xffu8; 56];                                         // 2^448 - 1 = p + 2^224
    let k: [u8; 56] = [0x77; 56];
    println!("--- (A) low-order / non-canonical u handling ---");
    for (name, u) in [("0", zero), ("1", one), ("p-1", pm1), ("p", p), ("p+1", p1), ("2^448-1", allff)] {
        let pk = PublicKey::from_bytes(&u);
        let out = x448(k, u);
        let outs = match out { None => "None".to_string(), Some(o) => if o.iter().all(|&b| b == 0) { "Some(ALL-ZERO)".into() } else { format!("Some({}..)", hex(&o[..4])) } };
        let dh = pk.map(|pk| hex(StaticSecret::from(k).diffie_hellman(&pk).as_bytes())).unwrap_or("-".into());
        println!("u={:<8} PublicKey::from_bytes={:<5} x448()={:<16} StaticSecret.diffie_hellman={}", name, pk.is_some(), outs, &dh[..dh.len().min(20)]);
    }
    println!("--- (B) raw ladder: MontgomeryPoint * EdwardsScalar ---");
    let g = MontgomeryPoint::GENERATOR;
    let mul = |k: u8| { let mut b = [0u8; 57]; b[0] = k; &g * &EdwardsScalar::from_bytes_mod_order(&b.into()) };
    let r: Vec<MontgomeryPoint> = (1..=8).map(mul).collect();
    for (i, pt) in r.iter().enumerate() { println!("[{}]G = {}...", i + 1, hex(&pt.as_bytes()[..10])); }
    println!("[1]G == [2]G: {}   [3]G == [4]G: {}   [5]G == [6]G: {}   [2]G == [4]G: {}", r[0] == r[1], r[2] == r[3], r[4] == r[5], r[1] == r[3]);
    // Cross-check against x448_unchecked with the same (unclamped-by-us) scalar bytes is not possible (x448 clamps); instead
    // check the ladder against itself: [2]([3]G) should equal [6]G and [3]([2]G) should equal [6]G.
    let two3 = { let mut b = [0u8; 57]; b[0] = 2; &r[2] * &EdwardsScalar::from_bytes_mod_order(&b.into()) };
    let three2 = { let mut b = [0u8; 57]; b[0] = 3; &r[1] * &EdwardsScalar::from_bytes_mod_order(&b.into()) };
    println!("[2]([3]G) == [6]G: {}   [3]([2]G) == [6]G: {}", two3 == r[5], three2 == r[5]);
}
