# simon-speck
Implementation for SIMON and SPECK cipher.

* [ ] `SIMON`
* [x] `SPECK 64/96 64/128 128/128 128/192 128/256`

# Introduction

Speck is part of a family of lightweight block ciphers publicly released by the National Security Agency (NSA) in June 2013.
Speck has been optimized for performance in software implementations, while its sister algorithm, Simon, has been optimized for hardware implementations.
Speck is an add–rotate–xor (ARX) cipher.

The NSA began working on the Simon and Speck ciphers in 2011.
The agency anticipated some agencies in the US federal government would need a cipher that would operate well on a diverse collection of Internet of Things devices while maintaining an acceptable level of security.

[Cited from Wikipedia](https://en.wikipedia.org/wiki/Speck_\(cipher\))

# Reference

This implementation replicates the reference code in the [Implementation Guide v1.1](https://nsacyber.github.io/simon-speck/implementations/ImplementationGuide1.1.pdf) by NSA Cyber-security, using macros to derive common patterns and crypto functions.

All implementation passed the tests with vectors served in the guide, took about 100 lines in total.

[Legal information about the cipher](https://nsacyber.github.io/simon-speck/legal/)

# Advisory

SIMON and SPECK cipher is NOT adopted as an ISO standard.
Using it may not meet certain security compliance requirements.

The cipher has been controversial due to history of NSA promoting ciphers which has backdoor design inside.

You decide whether to adopt this at your own discretion.
Given that all the institutions and enterprises that once promoted it, like Linux kernel and Google's Adiantum cipher, have suffered setbacks in the court of public opinion.

A report about NSA's attempts to promote SIMON/SPECK cipher as ISO standard: [Reuters, 2017: Distrustful U.S. allies force spy agency to back down in encryption fight](https://www.reuters.com/article/world/distrustful-us-allies-force-spy-agency-to-back-down-in-encryption-fight-idUSKCN1BW0GV/)

In view of the fact that this cipher having targeted analysis for a long time and has no attacked cases, running fast on low-level device, it is still valuable in fields like obfuscation for database auto-increase serial ID.

Which is my motivation to implement it.
