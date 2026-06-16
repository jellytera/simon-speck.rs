// Copyright 2026 Jelly Terra <jellyterra@proton.me>
// Use of this source code form is governed under the MIT license.

// Reference: https://nsacyber.github.io/simon-simon/implementations/ImplementationGuide1.1.pdf

macro_rules! rot_l {
    ($n:expr, $x:expr, $r:expr) => {
        ($x << $r) | ($x >> ($n - $r))
    };
}

macro_rules! rot_r {
    ($n:expr, $x:expr, $r:expr) => {
        ($x >> $r) | ($x << ($n - $r))
    };
}

macro_rules! f {
    ($n:expr, $x:expr) => {
        rot_l!($n, $x, 1) & rot_l!($n, $x, 8) ^ rot_l!($n, $x, 2)
    };
}

macro_rules! r2 {
    ($n:expr, $x:tt, $y:tt, $k1:expr, $k2:expr) => {
        $y ^= f!($n, $x);
        $y ^= $k1;
        $x ^= f!($n, $y);
        $x ^= $k2;
    };
}

macro_rules! derive_key_schedule {
    ($scale:ident, $roundsN:expr, $border:expr, $keysN:expr, $c:expr, $z:expr, $n:expr, $unit:ty = $($k:ident : $i:expr),* => $([$ri:ident, $r1:ident]),*) => {
        paste::paste! {
            pub fn [<simon_ $scale _key_schedule>](
                $(mut $k: $unit),*
            ) -> [$unit; $roundsN] {
                let mut rk = [0 as $unit; $roundsN];
                $(
                    rk[$i] = $k;
                )*
                const C: $unit = $c;
                let mut z = $z as u64;
                let mut i = 0;
                while i < $border {
                    $(
                        rk[i] = $ri;
                        $ri ^= C ^ (z & 1) as $unit ^ rot_r!($n, $r1, 3) ^ rot_r!($n, $r1, 4);
                        i += 1;
                        z >>= 1;
                    )*
                }
                rk
            }
        }
        derive_crypt!($scale, $roundsN, $n, $unit);
    };
    ($scale:ident, $roundsN:expr, $border:expr, $keysN:expr, $c:expr, $z:expr, $n:expr, $unit:ty = $($k:ident : $i:expr),* => $([$ri:ident, $r1:ident, $r2:ident]),*) => {
        paste::paste! {
            pub fn [<simon_ $scale _key_schedule>](
                $(mut $k: $unit),*
            ) -> [$unit; $roundsN] {
                let mut rk = [0 as $unit; $roundsN];
                $(
                    rk[$i] = $k;
                )*
                const C: $unit = $c;
                let mut z = $z as u64;
                let mut i = 0;
                while i < $border {
                    $(
                        rk[i] = $ri;
                        $ri ^= C ^ (z & 1) as $unit ^ rot_r!($n, $r1, 3) ^ $r2 ^ rot_r!($n, $r1, 4) ^ rot_r!($n, $r2, 1);
                        i += 1;
                        z >>= 1;
                    )*
                }
                rk
            }
        }
        derive_crypt!($scale, $roundsN, $n, $unit);
    };
    ($scale:ident, $roundsN:expr, $border:expr, $keysN:expr, $c:expr, $z:expr, $n:expr, $unit:ty = $($k:ident : $i:expr),* => $([$off:expr, $bit:expr, $ri:ident, $r1:ident]),*) => {
        paste::paste! {
            pub fn [<simon_ $scale _key_schedule>](
                $(mut $k: $unit),*
            ) -> [$unit; $roundsN] {
                let mut rk = [0 as $unit; $roundsN];
                $(
                    rk[$i] = $k;
                )*
                const C: $unit = $c;
                let mut z = $z as u64;
                let mut i = 0;
                while i < $border {
                    $(
                        rk[i] = $ri;
                        $ri ^= C ^ (z & 1) as $unit ^ rot_r!($n, $r1, 3) ^ rot_r!($n, $r1, 4);
                        i += 1;
                        z >>= 1;
                    )*
                }
                $(
                    rk[$border + $off] = $ri;
                    $ri ^= C ^ $bit ^ rot_r!($n, $r1, 3) ^ rot_r!($n, $r1, 4);
                )*
                $(
                    rk[$border + $keysN + $off] = $ri;
                )*
                rk
            }
        }
        derive_crypt!($scale, $roundsN, $n, $unit);
    };
    ($scale:ident, $roundsN:expr, $border:expr, $keysN:expr, $c:expr, $z:expr, $n:expr, $unit:ty = $($k:ident : $i:expr),* => $([$off:expr, $bit:expr, $ri:ident, $r1:ident, $r2:ident]),*) => {
        paste::paste! {
            pub fn [<simon_ $scale _key_schedule>](
                $(mut $k: $unit),*
            ) -> [$unit; $roundsN] {
                let mut rk = [0 as $unit; $roundsN];
                $(
                    rk[$i] = $k;
                )*
                const C: $unit = $c;
                let mut z = $z as u64;
                let mut i = 0;
                while i < $border {
                    $(
                        rk[i] = $ri;
                        $ri ^= C ^ (z & 1) as $unit ^ rot_r!($n, $r1, 3) ^ rot_r!($n, $r1, 4) ^ $r2 ^ rot_r!($n, $r2, 1);
                        i += 1;
                        z >>= 1;
                    )*
                }
                $(
                    rk[$border + $off] = $ri;
                    $ri ^= C ^ $bit ^ rot_r!($n, $r1, 3) ^ rot_r!($n, $r1, 4) ^ $r2 ^ rot_r!($n, $r2, 1);
                )*
                $(
                    rk[$border + $keysN + $off] = $ri;
                )*
                rk
            }
        }
        derive_crypt!($scale, $roundsN, $n, $unit);
    };
}

macro_rules! derive_crypt {
    ($scale:ident, $roundsN:expr, $n:expr, $unit:ty) => {
        paste::paste! {
            pub fn [<simon_ $scale _encrypt>](rk: [$unit; $roundsN], mut b1: $unit, mut b2: $unit) -> ($unit, $unit) {
                let mut i = 0;
                while i < ($roundsN & !1) {
                    let rk1 = rk[i];
                    i += 1;
                    let rk2 = rk[i];
                    i += 1;
                    r2!($n, b2, b1, rk1, rk2);
                }
                if $roundsN % 2 == 1 {
                    let t = b2;
                    b2 = b1 ^ f!($n, b2) ^ rk[$roundsN - 1];
                    b1 = t;
                }
                (b1, b2)
            }
            pub fn [<simon_ $scale _decrypt>](rk: [$unit; $roundsN], mut b1: $unit, mut b2: $unit) -> ($unit, $unit) {
                if $roundsN % 2 == 1 {
                    let t = b1;
                    b1 = b2 ^ f!($n, b1) ^ rk[$roundsN - 1];
                    b2 = t;
                }
                let mut i = ($roundsN & !1) - 1;
                loop {
                    let rk1 = rk[i];
                    i -= 1;
                    let rk2 = rk[i];
                    r2!($n, b1, b2, rk1, rk2);
                    if i == 0 {
                        break;
                    }
                    i -= 1;
                }
                (b1, b2)
            }
        }
    };
}

derive_key_schedule!(b64_k96,   42, 42, 3,         0xfffffffc, 0x7369f885192c0ef5, 32, u32 = k1:0, k2:1, k3:2       => [k1, k3], [k2, k1], [k3, k2]);
derive_key_schedule!(b64_k128,  44, 42, 3,         0xfffffffc, 0xfc2ce51207a635db, 32, u32 = k1:0, k2:1, k3:2, k4:3 => [k1, k4, k2], [k2, k1, k3], [k3, k2, k4], [k4, k3, k1]);

derive_key_schedule!(b128_k128, 68, 64, 2, 0xfffffffffffffffc, 0x7369f885192c0ef5, 64, u64 = k1:0, k2:1             => [0, 1, k1, k2], [1, 0, k2, k1]);
derive_key_schedule!(b128_k192, 69, 63, 3, 0xfffffffffffffffc, 0xfc2ce51207a635db, 64, u64 = k1:0, k2:1, k3:2       => [0, 1, k1, k3], [1, 0, k2, k1], [2, 1, k3, k2]);
derive_key_schedule!(b128_k256, 72, 64, 4, 0xfffffffffffffffc, 0xfdc94c3a046d678b, 64, u64 = k1:0, k2:1, k3:2, k4:3 => [0, 0, k1, k4, k2], [1, 1, k2, k1, k3], [2, 0, k3, k2, k4], [3, 0, k4, k3, k1]);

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

    assert_eq!(simon_b64_k96_encrypt(k96, 0x6e696c63, 0x6f722067), (0x111a8fc8, 0x5ca2e27f));
    assert_eq!(simon_b64_k128_encrypt(k128, 0x20646e75, 0x656b696c), (0xb9dfa07a, 0x44c8fc20));

    assert_eq!(simon_b64_k96_decrypt(k96, 0x111a8fc8, 0x5ca2e27f), (0x6e696c63, 0x6f722067));
    assert_eq!(simon_b64_k128_decrypt(k128, 0xb9dfa07a, 0x44c8fc20), (0x20646e75, 0x656b696c));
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

    assert_eq!(simon_b128_k128_encrypt(k128, 0x6c6c657661727420, 0x6373656420737265), (0x65aa832af84e0bbc, 0x49681b1e1e54fe3f));
    assert_eq!(simon_b128_k192_encrypt(k192, 0x6568772065626972, 0x206572656874206e), (0x6c9c8d6e2597b85b, 0xc4ac61effcdc0d4f));
    assert_eq!(simon_b128_k256_encrypt(k256, 0x6d69732061207369, 0x74206e69206d6f6f), (0x3bf72a87efe7b868, 0x8d2b5579afc8a3a0));

    assert_eq!(simon_b128_k128_decrypt(k128, 0x65aa832af84e0bbc, 0x49681b1e1e54fe3f), (0x6c6c657661727420, 0x6373656420737265));
    assert_eq!(simon_b128_k192_decrypt(k192, 0x6c9c8d6e2597b85b, 0xc4ac61effcdc0d4f), (0x6568772065626972, 0x206572656874206e));
    assert_eq!(simon_b128_k256_decrypt(k256, 0x3bf72a87efe7b868, 0x8d2b5579afc8a3a0), (0x6d69732061207369, 0x74206e69206d6f6f));
}
