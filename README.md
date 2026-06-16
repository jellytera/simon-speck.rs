# simon-speck

Implementation in Rust for SIMON and SPECK block ciphers.

- [x] `SIMON`
  - [x] `64/96`
  - [x] `64/128`
  - [x] `128/128`
  - [x] `128/192`
  - [x] `128/256`
- [x] `SPECK`
  - [x] `64/96`
  - [x] `64/128`
  - [x] `128/128`
  - [x] `128/192`
  - [x] `128/256`

```rust
fn speck_b64_k96_key_schedule(k1: u32, k2: u32, k3: u32) -> [u32; 26]
fn speck_b64_k96_encrypt(rk: [u32; 26], b1: u32, b2: u32) -> (u32, u32)
fn speck_b64_k96_decrypt(rk: [u32; 26], b1: u32, b2: u32) -> (u32, u32)

fn speck_b64_k128_key_schedule(k1: u32, k2: u32, k3: u32, k4: u32) -> [u32; 27]
fn speck_b64_k128_encrypt(rk: [u32; 27], b1: u32, b2: u32) -> (u32, u32)
fn speck_b64_k128_decrypt(rk: [u32; 27], b1: u32, b2: u32) -> (u32, u32)

fn speck_b128_k128_key_schedule(k1: u64, k2: u64) -> [u64; 32]
fn speck_b128_k128_encrypt(rk: [u64; 32], b1: u64, b2: u64) -> (u64, u64)
fn speck_b128_k128_decrypt(rk: [u64; 32], b1: u64, b2: u64) -> (u64, u64)

fn speck_b128_k192_key_schedule(k1: u64, k2: u64, k3: u64) -> [u64; 33]
fn speck_b128_k192_encrypt(rk: [u64; 33], b1: u64, b2: u64) -> (u64, u64)
fn speck_b128_k192_decrypt(rk: [u64; 33], b1: u64, b2: u64) -> (u64, u64)

fn speck_b128_k256_key_schedule(k1: u64, k2: u64, k3: u64, k4: u64) -> [u64; 34]
fn speck_b128_k256_encrypt(rk: [u64; 34], b1: u64, b2: u64) -> (u64, u64)
fn speck_b128_k256_decrypt(rk: [u64; 34], b1: u64, b2: u64) -> (u64, u64)
```

```rust
fn simon_b64_k96_key_schedule(k1: u32, k2: u32, k3: u32) -> [u32; 42]
fn simon_b64_k96_encrypt(rk: [u32; 42], b1: u32, b2: u32) -> (u32, u32)
fn simon_b64_k96_decrypt(rk: [u32; 42], b1: u32, b2: u32) -> (u32, u32)

fn simon_b64_k128_key_schedule(k1: u32, k2: u32, k3: u32, k4: u32) -> [u32; 44]
fn simon_b64_k128_encrypt(rk: [u32; 44], b1: u32, b2: u32) -> (u32, u32)
fn simon_b64_k128_decrypt(rk: [u32; 44], b1: u32, b2: u32) -> (u32, u32)

fn simon_b128_k128_key_schedule(k1: u64, k2: u64) -> [u64; 68]
fn simon_b128_k128_encrypt(rk: [u64; 68], b1: u64, b2: u64) -> (u64, u64)
fn simon_b128_k128_decrypt(rk: [u64; 68], b1: u64, b2: u64) -> (u64, u64)

fn simon_b128_k192_key_schedule(k1: u64, k2: u64, k3: u64) -> [u64; 69]
fn simon_b128_k192_encrypt(rk: [u64; 69], b1: u64, b2: u64) -> (u64, u64)
fn simon_b128_k192_decrypt(rk: [u64; 69], b1: u64, b2: u64) -> (u64, u64)

fn simon_b128_k256_key_schedule(k1: u64, k2: u64, k3: u64, k4: u64) -> [u64; 72]
fn simon_b128_k256_encrypt(rk: [u64; 72], b1: u64, b2: u64) -> (u64, u64)
fn simon_b128_k256_decrypt(rk: [u64; 72], b1: u64, b2: u64) -> (u64, u64)
```

# What are SIMON and SPECK?

SIMON and SPECK are families of lightweight block ciphers publicly released by the National Security Agency (NSA) in June 2013.

- SPECK, add–rotate–xor (ARX) cipher, has been optimized for performance in software implementations.
- SIMON, Feistel cipher, has been optimized for hardware implementations.

This implementation replicates the reference code in the [Implementation Guide v1.1](https://nsacyber.github.io/simon-speck/implementations/ImplementationGuide1.1.pdf) by NSA Cyber-security, using macros to derive common patterns and crypto functions.

SPECK is simple, took about 100 lines in total.
SIMON is designed for hardware, has more variants in different cases.

All implementation passed the tests with vectors served in the guide.

[Legal information about the cipher](https://nsacyber.github.io/simon-speck/legal/)

# Advisory

SIMON and SPECK cipher is NOT adopted as an ISO standard.
Using it may not meet certain security compliance requirements in global.

Even while NSA is _eating its own dog food_, using SIMON and SPECK in their devices, the ciphers have been controversial due to history of NSA promoting ciphers which has backdoor design inside.

You decide whether to adopt this at your own discretion.
Given that all the institutions and enterprises that once promoted it, like Linux kernel and Google's Adiantum cipher, have suffered setbacks in the court of public opinion.

> The NSA began working on the SIMON and SPECK ciphers in 2011.
> The agency anticipated some agencies in the US federal government would need a cipher that would operate well on a diverse collection of Internet of Things devices while maintaining an acceptable level of security.
>
> [Cited from Wikipedia](<https://en.wikipedia.org/wiki/Speck_(cipher)>)

> A report about NSA's attempts to promote SIMON/SPECK cipher as ISO standard: [Reuters, 2017: Distrustful U.S. allies force spy agency to back down in encryption fight](https://www.reuters.com/article/world/distrustful-us-allies-force-spy-agency-to-back-down-in-encryption-fight-idUSKCN1BW0GV/)

In view of the fact that this cipher having targeted analysis for a long time and has no attacked cases, running fast on low-level device, it is still valuable.

For me, obfuscation for database auto-increase serial ID, is my motivation to implement it.
