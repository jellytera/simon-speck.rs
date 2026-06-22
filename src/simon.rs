// Copyright 2026 Jelly Terra <jellyterra@proton.me>
// Use of this source code form is governed under the MIT license.

// Reference: https://nsacyber.github.io/simon-simon/implementations/ImplementationGuide1.1.pdf

macro_rules! rot_l {
    ($ws:expr, $x:expr, $r:expr) => {
        ($x << $r) | ($x >> ($ws - $r))
    };
}

macro_rules! rot_r {
    ($ws:expr, $x:expr, $r:expr) => {
        ($x >> $r) | ($x << ($ws - $r))
    };
}

macro_rules! f {
    ($ws:expr, $x:expr) => {
        rot_l!($ws, $x, 1) & rot_l!($ws, $x, 8) ^ rot_l!($ws, $x, 2)
    };
}

macro_rules! r2 {
    ($ws:expr, $x:tt, $y:tt, $k1:expr, $k2:expr) => {
        $y ^= f!($ws, $x);
        $y ^= $k1;
        $x ^= f!($ws, $y);
        $x ^= $k2;
    };
}

macro_rules! derive_key_schedule {
    ($bs:expr, $ks:expr, $ws:expr, $block:ty, $word:ty, $roundsN:expr, $border:expr, $keysN:expr, $c:expr, $z:expr => $($k:ident : $i:expr),* => $([$ri:ident, $r1:ident]),*) => {
        paste::paste! {
            pub fn [<simon_b $bs _k $ks _key_schedule>](
                $(mut $k: $word),*
            ) -> [$word; $roundsN] {
                let mut rk = [0 as $word; $roundsN];
                const C: $word = $c;
                let mut z = $z as u64;
                let mut i = 0;
                while i < $border {
                    $(
                        rk[i] = $ri;
                        $ri ^= C ^ (z & 1) as $word ^ rot_r!($ws, $r1, 3) ^ rot_r!($ws, $r1, 4);
                        i += 1;
                        z >>= 1;
                    )*
                }
                rk
            }
        }
        derive_crypt!($bs, $ks, $ws, $block, $word, $roundsN);
    };
    ($bs:expr, $ks:expr, $ws:expr, $block:ty, $word:ty, $roundsN:expr, $border:expr, $keysN:expr, $c:expr, $z:expr => $($k:ident : $i:expr),* => $([$ri:ident, $r1:ident, $r2:ident]),*) => {
        paste::paste! {
            pub fn [<simon_b $bs _k $ks _key_schedule>](
                $(mut $k: $word),*
            ) -> [$word; $roundsN] {
                let mut rk = [0 as $word; $roundsN];
                const C: $word = $c;
                let mut z = $z as u64;
                let mut i = 0;
                while i < $border {
                    $(
                        rk[i] = $ri;
                        $ri ^= C ^ (z & 1) as $word ^ rot_r!($ws, $r1, 3) ^ $r2 ^ rot_r!($ws, $r1, 4) ^ rot_r!($ws, $r2, 1);
                        i += 1;
                        z >>= 1;
                    )*
                }
                rk
            }
        }
        derive_crypt!($bs, $ks, $ws, $block, $word, $roundsN);
    };
    ($bs:expr, $ks:expr, $ws:expr, $block:ty, $word:ty, $roundsN:expr, $border:expr, $keysN:expr, $c:expr, $z:expr => $($k:ident : $i:expr),* => $([$off:expr, $bit:expr, $ri:ident, $r1:ident]),*) => {
        paste::paste! {
            pub fn [<simon_b $bs _k $ks _key_schedule>](
                $(mut $k: $word),*
            ) -> [$word; $roundsN] {
                let mut rk = [0 as $word; $roundsN];
                const C: $word = $c;
                let mut z = $z as u64;
                let mut i = 0;
                while i < $border {
                    $(
                        rk[i] = $ri;
                        $ri ^= C ^ (z & 1) as $word ^ rot_r!($ws, $r1, 3) ^ rot_r!($ws, $r1, 4);
                        i += 1;
                        z >>= 1;
                    )*
                }
                $(
                    rk[$border + $off] = $ri;
                    $ri ^= C ^ $bit ^ rot_r!($ws, $r1, 3) ^ rot_r!($ws, $r1, 4);
                )*
                $(
                    rk[$border + $keysN + $off] = $ri;
                )*
                rk
            }
        }
        derive_crypt!($bs, $ks, $ws, $block, $word, $roundsN);
    };
    ($bs:expr, $ks:expr, $ws:expr, $block:ty, $word:ty, $roundsN:expr, $border:expr, $keysN:expr, $c:expr, $z:expr => $($k:ident : $i:expr),* => $([$off:expr, $bit:expr, $ri:ident, $r1:ident, $r2:ident]),*) => {
        paste::paste! {
            pub fn [<simon_b $bs _k $ks _key_schedule>](
                $(mut $k: $word),*
            ) -> [$word; $roundsN] {
                let mut rk = [0 as $word; $roundsN];
                const C: $word = $c;
                let mut z = $z as u64;
                let mut i = 0;
                while i < $border {
                    $(
                        rk[i] = $ri;
                        $ri ^= C ^ (z & 1) as $word ^ rot_r!($ws, $r1, 3) ^ rot_r!($ws, $r1, 4) ^ $r2 ^ rot_r!($ws, $r2, 1);
                        i += 1;
                        z >>= 1;
                    )*
                }
                $(
                    rk[$border + $off] = $ri;
                    $ri ^= C ^ $bit ^ rot_r!($ws, $r1, 3) ^ rot_r!($ws, $r1, 4) ^ $r2 ^ rot_r!($ws, $r2, 1);
                )*
                $(
                    rk[$border + $keysN + $off] = $ri;
                )*
                rk
            }
        }
        derive_crypt!($bs, $ks, $ws, $block, $word, $roundsN);
    };
}

macro_rules! derive_crypt {
    ($bs:expr, $ks:expr, $ws:expr, $block:ty, $word:ty, $roundsN:expr) => {
        paste::paste! {
            pub type [<SimonRkB $bs K $ks>] = [$word; $roundsN];
            pub fn [<simon_b $bs _k $ks _encrypt>](rk: &[$word; $roundsN], block: $block) -> $block {
                let mut b2 = (block >> $ws) as $word;
                let mut b1 = block as $word;
                let mut i = 0;
                while i < ($roundsN & !1) {
                    let rk1 = rk[i];
                    i += 1;
                    let rk2 = rk[i];
                    i += 1;
                    r2!($ws, b2, b1, rk1, rk2);
                }
                if $roundsN % 2 == 1 {
                    let t = b2;
                    b2 = b1 ^ f!($ws, b2) ^ rk[$roundsN - 1];
                    b1 = t;
                }
                ((b2 as $block) << $ws) | (b1 as $block)
            }
            pub fn [<simon_b $bs _k $ks _decrypt>](rk: &[$word; $roundsN], block: $block) -> $block {
                let mut b2 = (block >> $ws) as $word;
                let mut b1 = block as $word;
                if $roundsN % 2 == 1 {
                    let t = b1;
                    b1 = b2 ^ f!($ws, b1) ^ rk[$roundsN - 1];
                    b2 = t;
                }
                let mut i = ($roundsN & !1) - 1;
                loop {
                    let rk1 = rk[i];
                    i -= 1;
                    let rk2 = rk[i];
                    r2!($ws, b1, b2, rk1, rk2);
                    if i == 0 {
                        break;
                    }
                    i -= 1;
                }
                ((b2 as $block) << $ws) | (b1 as $block)
            }
        }
    };
}

derive_key_schedule!( 64,  96, 32,  u64, u32, 42, 42, 3,         0xfffffffc, 0x7369f885192c0ef5 => k1:0, k2:1, k3:2       => [k1, k3], [k2, k1], [k3, k2]);
derive_key_schedule!( 64, 128, 32,  u64, u32, 44, 42, 3,         0xfffffffc, 0xfc2ce51207a635db => k1:0, k2:1, k3:2, k4:3 => [k1, k4, k2], [k2, k1, k3], [k3, k2, k4], [k4, k3, k1]);

derive_key_schedule!(128, 128, 64, u128, u64, 68, 64, 2, 0xfffffffffffffffc, 0x7369f885192c0ef5 => k1:0, k2:1             => [0, 1, k1, k2], [1, 0, k2, k1]);
derive_key_schedule!(128, 192, 64, u128, u64, 69, 63, 3, 0xfffffffffffffffc, 0xfc2ce51207a635db => k1:0, k2:1, k3:2       => [0, 1, k1, k3], [1, 0, k2, k1], [2, 1, k3, k2]);
derive_key_schedule!(128, 256, 64, u128, u64, 72, 64, 4, 0xfffffffffffffffc, 0xfdc94c3a046d678b => k1:0, k2:1, k3:2, k4:3 => [0, 0, k1, k4, k2], [1, 1, k2, k1, k3], [2, 0, k3, k2, k4], [3, 0, k4, k3, k1]);

#[test]
fn test_b64() {
    const K1: u32 = 0x03020100;
    const K2: u32 = 0x0b0a0908;
    const K3: u32 = 0x13121110;
    const K4: u32 = 0x1b1a1918;

    let k96 = simon_b64_k96_key_schedule(K1, K2, K3);
    let k128 = simon_b64_k128_key_schedule(K1, K2, K3, K4);

    assert_eq!(k96[21], 0x0ca19efc);
    assert_eq!(k128[43], 0x15df4696);

    assert_eq!(simon_b64_k96_encrypt(&k96, 0x6f7220676e696c63), 0x5ca2e27f111a8fc8);
    assert_eq!(simon_b64_k128_encrypt(&k128, 0x656b696c20646e75), 0x44c8fc20b9dfa07a);

    assert_eq!(simon_b64_k96_decrypt(&k96, 0x5ca2e27f111a8fc8), 0x6f7220676e696c63);
    assert_eq!(simon_b64_k128_decrypt(&k128, 0x44c8fc20b9dfa07a), 0x656b696c20646e75);
}

#[test]
fn test_b128() {
    const K1: u64 = 0x0706050403020100;
    const K2: u64 = 0x0f0e0d0c0b0a0908;
    const K3: u64 = 0x1716151413121110;
    const K4: u64 = 0x1f1e1d1c1b1a1918;

    let k128 = simon_b128_k128_key_schedule(K1, K2);
    let k192 = simon_b128_k192_key_schedule(K1, K2, K3);
    let k256 = simon_b128_k256_key_schedule(K1, K2, K3, K4);

    assert_eq!(k128[67], 0x29b0397872648490);
    assert_eq!(k192[68], 0x94464fc0475a17c7);
    assert_eq!(k256[71], 0xc46d2a8df85ca638);

    assert_eq!(simon_b128_k128_encrypt(&k128, 0x63736564207372656c6c657661727420), 0x49681b1e1e54fe3f65aa832af84e0bbc);
    assert_eq!(simon_b128_k192_encrypt(&k192, 0x206572656874206e6568772065626972), 0xc4ac61effcdc0d4f6c9c8d6e2597b85b);
    assert_eq!(simon_b128_k256_encrypt(&k256, 0x74206e69206d6f6f6d69732061207369), 0x8d2b5579afc8a3a03bf72a87efe7b868);

    assert_eq!(simon_b128_k128_decrypt(&k128, 0x49681b1e1e54fe3f65aa832af84e0bbc), 0x63736564207372656c6c657661727420);
    assert_eq!(simon_b128_k192_decrypt(&k192, 0xc4ac61effcdc0d4f6c9c8d6e2597b85b), 0x206572656874206e6568772065626972);
    assert_eq!(simon_b128_k256_decrypt(&k256, 0x8d2b5579afc8a3a03bf72a87efe7b868), 0x74206e69206d6f6f6d69732061207369);
}
