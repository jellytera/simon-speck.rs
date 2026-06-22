// Copyright 2026 Jelly Terra <jellyterra@proton.me>
// Use of this source code form is governed under the MIT license.

// Reference: https://nsacyber.github.io/simon-speck/implementations/ImplementationGuide1.1.pdf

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

macro_rules! encrypt_round {
    ($ws:expr, $x:tt, $y:tt, $k:expr) => {
        $x = rot_r!($ws, $x, 8);
        $x = $x.wrapping_add($y);
        $x ^= $k;
        $y = rot_l!($ws, $y, 3);
        $y ^= $x;
    };
}

macro_rules! decrypt_round {
    ($ws:expr, $x:tt, $y:tt, $k:expr) => {
        $y ^= $x;
        $y = rot_r!($ws, $y, 3);
        $x ^= $k;
        $x = $x.wrapping_sub($y);
        $x = rot_l!($ws, $x, 8);
    };
}

macro_rules! derive_crypto {
    ($bs:expr, $ks:expr, $ws:expr, $block:ty, $word:ty, $roundsN:expr, $border:expr, $last:expr => $($k:ident),*) => {
        paste::paste! {
            pub type [<SpeckRkB $bs K $ks>] = [$word; $roundsN];
            pub fn [<speck_b $bs _k $ks _key_schedule>](
                mut k1: $word,
                $(mut $k: $word),*
            ) -> [$word; $roundsN] {
                let mut rk = [0 as $word; $roundsN];
                let mut i = 0 as $word;
                while i < $border {
                    $(
                        rk[i as usize] = k1;
                        encrypt_round!($ws, $k, k1, i);
                        i += 1;
                    )*
                }
                if $last {
                    rk[$roundsN - 1] = k1;
                }
                rk
            }
            pub fn [<speck_b $bs _k $ks _encrypt>](rk: &[$word; $roundsN], block: $block) -> $block {
                let mut b2 = (block >> $ws) as $word;
                let mut b1 = block as $word;
                let mut i = 0;
                while i != $roundsN {
                    encrypt_round!($ws, b2, b1, rk[i]);
                    i += 1;
                }
                ((b2 as $block) << $ws) | (b1 as $block)
            }
            pub fn [<speck_b $bs _k $ks _decrypt>](rk: &[$word; $roundsN], block: $block) -> $block {
                let mut b2 = (block >> $ws) as $word;
                let mut b1 = block as $word;
                let mut i = $roundsN - 1;
                loop {
                    decrypt_round!($ws, b2, b1, rk[i]);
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

derive_crypto!(64, 96,  32, u64, u32, 26, 26, false => k2, k3);
derive_crypto!(64, 128, 32, u64, u32, 27, 27, false => k2, k3, k4);

derive_crypto!(128, 128, 64, u128, u64, 32, 31, true => k2);
derive_crypto!(128, 192, 64, u128, u64, 33, 32, true => k2, k3);
derive_crypto!(128, 256, 64, u128, u64, 34, 33, true => k2, k3, k4);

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

    assert_eq!(speck_b64_k96_encrypt(&k96, 0x74614620736e6165), 0x9f7952ec4175946c);
    assert_eq!(speck_b64_k128_encrypt(&k128, 0x3b7265747475432d), 0x8c6fa548454e028b);

    assert_eq!(speck_b64_k96_decrypt(&k96, 0x9f7952ec4175946c), 0x74614620736e6165);
    assert_eq!(speck_b64_k128_decrypt(&k128, 0x8c6fa548454e028b), 0x3b7265747475432d);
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

    assert_eq!(speck_b128_k128_encrypt(&k128, 0x6c617669757165207469206564616d20), 0xa65d9851797832657860fedf5c570d18);
    assert_eq!(speck_b128_k192_encrypt(&k192, 0x726148206665696843206f7420746e65), 0x1be4cf3a13135566f9bc185de03c1886);
    assert_eq!(speck_b128_k256_encrypt(&k256, 0x65736f6874206e49202e72656e6f6f70), 0x4109010405c0f53e4eeeb48d9c188f43);

    assert_eq!(speck_b128_k128_decrypt(&k128, 0xa65d9851797832657860fedf5c570d18), 0x6c617669757165207469206564616d20);
    assert_eq!(speck_b128_k192_decrypt(&k192, 0x1be4cf3a13135566f9bc185de03c1886), 0x726148206665696843206f7420746e65);
    assert_eq!(speck_b128_k256_decrypt(&k256, 0x4109010405c0f53e4eeeb48d9c188f43), 0x65736f6874206e49202e72656e6f6f70);
}
