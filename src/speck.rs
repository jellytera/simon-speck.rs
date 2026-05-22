// Copyright 2026 Jelly Terra <jellyterra@proton.me>
// Use of this source code form is governed under the MIT license.

// Reference: https://nsacyber.github.io/simon-speck/implementations/ImplementationGuide1.1.pdf

macro_rules! rot_l {
    ($n:expr, $x:tt, $r:tt) => {
        ($x << $r) | ($x >> ($n - $r))
    };
}

macro_rules! rot_r {
    ($n:expr, $x:tt, $r:tt) => {
        ($x >> $r) | ($x << ($n - $r))
    };
}

macro_rules! encrypt_round {
    ($n:expr, $x:tt, $y:tt, $k:expr) => {
        $x = rot_r!($n, $x, 8);
        $x = $x.wrapping_add($y);
        $x ^= $k;
        $y = rot_l!($n, $y, 3);
        $y ^= $x;
    };
}

macro_rules! decrypt_round {
    ($n:expr, $x:tt, $y:tt, $k:expr) => {
        $y ^= $x;
        $y = rot_r!($n, $y, 3);
        $x ^= $k;
        $x = $x.wrapping_sub($y);
        $x = rot_l!($n, $x, 8);
    };
}

macro_rules! derive_crypto {
    ($scale:ident, $n:expr, $unit:ty, $roundsN:expr, $border:expr, $last:expr => $($k:ident),*) => {
        paste::paste! {
            pub fn [<speck_ $scale _key_schedule>](
                mut k1: $unit,
                $(mut $k: $unit),*
            ) -> [$unit; $roundsN] {
                let mut keys = [0 as $unit; $roundsN];
                let mut i = 0 as $unit;
                while i < $border {
                    $(
                        keys[i as usize] = k1;
                        encrypt_round!($n, $k, k1, i);
                        i += 1;
                    )*
                }
                if $last {
                    keys[$roundsN - 1] = k1;
                }
                keys
            }
            pub fn [<speck_ $scale _encrypt>](keys: [$unit; $roundsN], mut b1: $unit, mut b2: $unit) -> ($unit, $unit) {
                let mut i = 0;
                while i != $roundsN {
                    encrypt_round!($n, b2, b1, keys[i]);
                    i += 1;
                }
                (b1, b2)
            }
            pub fn [<speck_ $scale _decrypt>](keys: [$unit; $roundsN], mut b1: $unit, mut b2: $unit) -> ($unit, $unit) {
                let mut i = $roundsN - 1;
                loop {
                    decrypt_round!($n, b2, b1, keys[i]);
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

derive_crypto!(b64_k96,  32, u32, 26, 26, false => k2, k3);
derive_crypto!(b64_k128, 32, u32, 27, 27, false => k2, k3, k4);

derive_crypto!(b128_k128, 64, u64, 32, 31, true => k2);
derive_crypto!(b128_k192, 64, u64, 33, 32, true => k2, k3);
derive_crypto!(b128_k256, 64, u64, 34, 33, true => k2, k3, k4);

#[test]
fn test_b64() {
    const K1: u32 = 0x03020100;
    const K2: u32 = 0x0b0a0908;
    const K3: u32 = 0x13121110;
    const K4: u32 = 0x1b1a1918;

    let k96 = speck_b64_k96_key_schedule(K1, K2, K3);
    let k128 = speck_b64_k128_key_schedule(K1, K2, K3, K4);

    assert_eq!(k96[25], 0x2fa7e901);
    assert_eq!(k128[26], 0xfe6b523a);

    assert_eq!(speck_b64_k96_encrypt(k96, 0x736e6165, 0x74614620), (0x4175946c, 0x9f7952ec));
    assert_eq!(speck_b64_k128_encrypt(k128, 0x7475432d, 0x3b726574), (0x454e028b, 0x8c6fa548));

    assert_eq!(speck_b64_k96_decrypt(k96, 0x4175946c, 0x9f7952ec), (0x736e6165, 0x74614620));
    assert_eq!(speck_b64_k128_decrypt(k128, 0x454e028b, 0x8c6fa548), (0x7475432d, 0x3b726574));
}

#[test]
fn test_b128() {
    const K1: u64 = 0x0706050403020100;
    const K2: u64 = 0x0f0e0d0c0b0a0908;
    const K3: u64 = 0x1716151413121110;
    const K4: u64 = 0x1f1e1d1c1b1a1918;

    let k128 = speck_b128_k128_key_schedule(K1, K2);
    let k192 = speck_b128_k192_key_schedule(K1, K2, K3);
    let k256 = speck_b128_k256_key_schedule(K1, K2, K3, K4);

    assert_eq!(k128[31], 0x2199c870db8ec93f);
    assert_eq!(k192[32], 0x372dd2b830c61709);
    assert_eq!(k256[33], 0xf4d26f589a56b276);

    assert_eq!(speck_b128_k128_encrypt(k128, 0x7469206564616d20, 0x6c61766975716520), (0x7860fedf5c570d18, 0xa65d985179783265));
    assert_eq!(speck_b128_k192_encrypt(k192, 0x43206f7420746e65, 0x7261482066656968), (0xf9bc185de03c1886, 0x1be4cf3a13135566));
    assert_eq!(speck_b128_k256_encrypt(k256, 0x202e72656e6f6f70, 0x65736f6874206e49), (0x4eeeb48d9c188f43, 0x4109010405c0f53e));

    assert_eq!(speck_b128_k128_decrypt(k128, 0x7860fedf5c570d18, 0xa65d985179783265), (0x7469206564616d20, 0x6c61766975716520));
    assert_eq!(speck_b128_k192_decrypt(k192, 0xf9bc185de03c1886, 0x1be4cf3a13135566), (0x43206f7420746e65, 0x7261482066656968));
    assert_eq!(speck_b128_k256_decrypt(k256, 0x4eeeb48d9c188f43, 0x4109010405c0f53e), (0x202e72656e6f6f70, 0x65736f6874206e49));
}
