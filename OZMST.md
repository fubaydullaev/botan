# O‘zMSt Botan implementation

Current algorithm 2 numerical-domain rules and subgroup checks are documented in
[OZMST286_ALG2_DOMAINS.md](OZMST286_ALG2_DOMAINS.md). The 2026-11-27 correction
supersedes the earlier 255-bit/cofactor-one policy below: p is now 256 bits,
valid cofactors 1..4 are supported, and supplied section 5.2.3 plus full public
subgroup criteria are enforced. Dated validation records retain their original
scope; this does not imply production parameter/PKI or upstream approval.

Experimental local contribution on Botan 3.14.1. No upstream acceptance is claimed.

## Implemented scope

`HashFunction::create_or_throw("OZMST285-ALG2-TEST")` provides the Annex C algorithm 2 test digest. It selects `R3411_94_TestParam` explicitly and reuses Botan's existing compression code. Existing `GOST-R-34.11-94` continues using CryptoPro parameters. Neither production parameter A nor a generic O‘zMSt digest name is registered.

The source is the supplied 285-named PDF whose internal title is O‘z DSt 1106:2009. Tests record the two Annex C inputs and convert printed integer outputs to the conventional digest octet order. This establishes coverage of those examples, not full 2024 conformance. The test harness additionally checks fragmented input, state copies, reset and repeated finalization. Existing GOST vectors exercise the unchanged default.

The underlying GOST modules are marked deprecated by Botan. Their future removal and the API shape need maintainer review before upstream submission. No production OID mapping is inferred from these test parameters.

## Build and test

Configure with GCC and Python:

```
python configure.py --cc=gcc --os=mingw --cpu=x86_64 --minimized-build --enable-modules=ozmst285,ozmst285_alg1,ozmst270_alg1,ozmst270_alg3,ozmst270_gamma,ozmst270_mac,ozmst286_alg1,ozmst286_alg2,pcurves_generic,cbc,cfb,hex,system_rng --build-targets=static,tests --without-documentation --disable-shared-library --build-tool=ninja
ninja botan-test.exe
botan-test.exe ozmst270_alg1 ozmst286_alg1_key ozmst286_alg1 ozmst286_alg2 ozmst270_mac ozmst270_gamma ozmst270_alg3 ozmst285_alg1 ozmst285_explicit hash_algos hash_security_level invalid_name_hash
```

On Windows this checkout was configured using MSYS2 UCRT64 on PATH and an absolute path to Python. The Linux validation record below covers the latest committed prototype modules.

## Remaining scope

O‘zMSt 270 algorithm 1 functional-key hashing/refresh and interpretation resolution; O‘zMSt 285 algorithm 1 128-bit form; O‘zMSt 286 algorithm 1 keyed-hash/profile variants; ASN.1/PKI serialization and public API review; production parameter mappings and PKI encoding; broader cross-library and cross-platform integration. The 128-bit algorithm 1 trailer handling needs explicit resolution: section 6.1.1 specifies 256-bit length and checksum blocks alongside 128-bit message blocks, while the provided pseudocode is for the 256-bit form. Do not choose an undocumented truncation convention.

## Validation record

2026-11-19, Windows x64 GCC 15.2: `hash_algos hash_security_level invalid_name_hash` passed 161 assertions, including 26 O‘zMSt and 125 existing GOST digest assertions. Broader upstream CI and Linux remain separate gates.

## Explicit parameter API and interoperability

The internal prototype `OZMST285_Alg2_Explicit(span)` takes 128 nibble values in K1..K8 row order. It validates the input and owns its parameters; copies and new objects retain them. This is currently an internal header API pending upstream interface review. Arbitrary tables carry no claimed security level. No production named parameters are registered.

The O‘zMSt wrappers process a zero-filled message block for empty input before the length and checksum blocks, as specified by the supplied section 7.2. Existing Botan GOST empty-message behavior remains unchanged. The empty-message fixture is derived and cross-checked against ozmstprov, rather than claimed to be an official known answer.

The reproducible harness at `C:\zProjects\ozmst-upstream-review\interop\botan-openssl285.cpp` checks 68 cases: four tables (D-TEST, CryptoPro, and two synthetic permutations) across 17 lengths, including zero and block boundaries through 1024 bytes. Botan and OpenSSL use different streaming splits. All 68 comparisons pass. Bouncy Castle's empty-message path still needs a separate audit and correction before claiming equivalence across all libraries.

Latest Windows validation: 184 Botan assertions and 68 Botan/OpenSSL differential cases passed after the explicit-parameter and empty-input changes.

## Algorithm 1, 256-bit form

Module `ozmst285_alg1` provides the internal prototype `OZMST285_Alg1_256(key, compression)` with a 32-byte explicit hashing key and 256 nibble compression entries. It uses the row-major Annex A layout, validates lengths/even R/nibble range, owns its parameters and supports streaming, copies, fresh instances and reset after finalization. The module depends on `hash`, independently of the deprecated GOST modules. It registers no implicit parameter defaults or production OIDs and makes no security-strength claim.

The compression table used for Annex A testing retains the disclosed interpretation of seven printed out-of-range entries as decimal 10..15; these are explicit fixture inputs, not a silently installed normative production table. The full Annex A digest matches. Six prefix-length outputs are derived regression fixtures, distinct from the official worked example.

Windows validation now passes 211 Botan assertions, including 27 algorithm 1 assertions. An additional 68-case algorithm 1 corpus agrees with OpenSSL, Java and C#. Botan's arithmetic shares independently written ozmstprov code, so agreement with that provider is regression evidence, not an independent mathematical derivation. Java/C# comparisons and the worked example add separate evidence. The internal API, 128-bit form, Linux and remaining algorithms retain their roadmap gates.

## O‘zMSt 270 algorithm 3: block cipher and CFB64

Module `ozmst270_alg3` provides internal prototype `OZMST270_Alg3(sbox)` using explicit K1..K8 rows and a 256-bit key. It owns its S-box and uses Botan's existing GOST block primitive; no table is implied by an OID. New objects are unkeyed and retain their table. Clearing removes key material.

When Botan's `cfb` module is enabled, `OZMST270_Alg3_CFB64(sbox, direction)` implements the standard Botan `Cipher_Mode` interface over the native CFB primitive, with a strict eight-byte IV and explicit start/finish lifecycle. Full blocks can be streamed with `update`; `finish` handles a partial last block. Another message requires a fresh `start(iv)` call. Generic Botan CFB's empty-IV continuation behavior is not exposed by this adapter.

Windows checks: 228 targeted assertions passed (including 17 block/CFB assertions), and the existing GOST block-cipher suites passed 560 assertions. The E-TEST fixtures are explicit illustrative regression vectors carried forward from the other implementations, not official O‘zMSt production parameter assignments or claimed published known answers.

Gamma mode, imitation MAC and its variable output widths, official profile mappings, public API review and Linux tests remain open. This module currently depends on Botan's deprecated GOST primitive; upstream handling must be reviewed.

## Gamma mode

Module `ozmst270_gamma` provides internal prototype `OZMST270_Gamma(sbox)` implementing Botan's `StreamCipher` interface with an explicit 256-bit key and eight-byte IV. It supports in-place and fragmented processing and keystream generation. Rekeying clears the prior IV; new objects are unkeyed. Seeking is explicitly unsupported.

Counter addition implements the end-around carry given in supplied 270:2024 section 7.1, including an exact sum of 2^32 becoming 1. Tests synthesize IVs by decrypting selected initial register values and check literal counter increments at rollover boundaries. The illustrative E-TEST Gamma fixture also matches. Windows targeted validation passes 247 assertions, including 19 Gamma checks.

The same exact-carry review identified and corrected a boundary defect in both Bouncy Castle GOFB implementations. Existing GOST mode tests remain passing. The imitation MAC, variable tag widths, full interoperability/platform matrix and upstream API review remain open.

## Imitation MAC

Module `ozmst270_mac` provides internal prototype `OZMST270_MAC(sbox, bits=32)` through Botan's `MessageAuthenticationCode` interface. It validates an explicit 128-entry nibble table, a 256-bit key and tag widths 1..32. Messages must contain at least two blocks after padding (at least nine bytes). A failed minimum-length finalization leaves the message available for completion. Successful finalization resets message state and retains the key; clear removes the key. New instances own their parameters and are unkeyed.

Section 7.6 selects the high `bits` bits of N1. This prototype right-aligns that value and returns little-endian bytes, with zero unused bits in the final byte. This explicitly documented API packing is not a claim about a production protocol/PKI encoding. The 32-bit default matches existing implementations; shorter tags are now supported and cross-checked across all four libraries in the 1,792-case corpus.

Windows targeted validation passes 276 assertions, including 29 MAC checks: the illustrative MAC32 vector, streaming, minimum length and recovery, failed output-buffer finalization, key/nonce/table validation, lifecycle, verification, and derived truncation/packing fixtures at byte boundaries. The 56-case generated MAC32 corpus agrees across Botan, OpenSSL, Java and C#. Generated cases are regression evidence rather than official standard vectors. Commands and corpus provenance are in `interop/README.md` in the review packet.

## Mode interoperability update

The 152-case Gamma/CFB64 corpus now passes both directions across Botan, OpenSSL and both Bouncy Castle implementations. It covers four explicit tables, empty/partial/full-block messages through 1024 bytes and constructed Gamma rollover states, with different streaming splits per library. Corrupted/incomplete corpus rejection is checked in the Java/C# consumers. See the review packet `interop/README.md` for commands and checksum. This is Windows fixture coverage; Linux, signatures, remaining variants and production profiles retain their separate gates.

## O‘zMSt 286 algorithm 2 explicit-domain prototype: 2026-11-20

Module `ozmst286_alg2` provides internal `OZMST286_Alg2` public-key derivation, randomized digest signing/verification and message signing/verification through the explicit-table algorithm 2 digest. It accepts explicit prime-field domains with 255..256-bit field/order, cofactor one, group validation and the Hasse bound. Scalars are range-checked; zero digest modulo the group order maps to one. Randomness failures propagate.

Prototype formats are explicit: 32-byte big-endian private scalar, 32-byte little-endian digest, 65-byte SEC1 uncompressed public point and 64-byte signature `r || s` with fixed-width big-endian components. These conventions do not establish production ASN.1 or OID mappings. This class does not yet implement Botan `Public_Key`/`PK_Signer` interfaces, certificates, CSR or key serialization.

The supplied 286-named document is internally O‘z DSt 1092:2009; its Annex B point/domain/signature is tested as supplied. Windows GCC validation passes 300 targeted assertions, including 24 signature checks for the published signature, randomized operations, message/prehash equivalence, empty input, zero/order digests, malformed points and scalars, invalid signature components, sizes, tables, cofactor and failed RNG. The OpenSSL differential harness checks six digest cases in both signing directions: 12 positive cross-verifications and 12 altered-signature rejections. These generated checks supplement the supplied example and are not official additional vectors.

The module explicitly depends on Botan's deprecated `legacy_ec_point` backend. The supplied Annex B field prime is 1 modulo 4, whereas the current generic pcurves backend supports primes 3 modulo 4. Supporting this domain after legacy backend removal is an unresolved Botan 4 compatibility requirement. Linux, four-library signature interoperability, native public-key integration and upstream acceptance remain open.

### Four-library raw signature validation

The review packet `interop/check-ozmst286.ps1` tests every directed pair of OpenSSL, Botan, Java and C# over six digests: 72 distinct cross-library verifications and 72 altered-signature rejections pass on Windows. Six extra subprocess checks reject corrupt/truncated exchange files. Implementation source is unchanged from `f4f4f33`; this extends validation. Generated signatures are randomized build outputs, not official vectors. Linux, message-level comparisons, native public-key APIs and legacy-backend compatibility remain open.

## Linux validation: 2026-11-20

A fresh source export at `7f88d12` builds on Ubuntu 22.04 x86-64 under WSL2 with GCC 11.4. All 300 targeted assertions pass. The separate block suite passes 560 existing GOST assertions and repeats 17 O‘zMSt block/CFB assertions. The native Botan/OpenSSL corpus comparison passes all 2,136 digest/MAC/mode cases with outputs matching the Windows corpus (line endings normalized); MAC32 overlaps the width-32 subset. OpenSSL uses an isolated 3.5.9 build and the standalone provider at `b570410`.

Linux Botan/OpenSSL pass 12 mutual signature verifications plus 12 alteration rejections and verify twelve Windows Bouncy Castle signatures through both implementations (24 verifications plus 24 rejections). Both Windows Bouncy Castle runtimes also accept the twelve Linux-generated signatures. This is cross-platform exchange evidence, not native Linux Java/.NET execution or production profile conformance. The review packet `interop/README.md` and Linux scripts reproduce the scoped checks. Native public-key APIs, remaining variants, broader upstream CI and the deprecated legacy EC backend replacement remain open.

## Native Botan key and signature interfaces: 2026-11-20

Internal prototype classes `OZMST286_Alg2_PrivateKey` and `OZMST286_Alg2_PublicKey` now implement Botan's `Private_Key`/`Public_Key` interfaces and create owned `PK_Signer`/`PK_Verifier` operations. The explicit K1..K8 table belongs to the key's signing configuration and is copied into each operation. Operations can outlive the key object; private scalars use secure memory. Random key generation, public-only extraction, consistency checks and raw exports are supported. No new production parameters or factory defaults are registered.

```
OZMST286_Alg2_PrivateKey key(group, private_scalar_be, sbox, rng);
PK_Signer signer(key, rng);                 // streaming explicit-table message digest
const auto signature = signer.sign_message(message, rng);
auto public_key = key.public_key();
PK_Verifier verifier(*public_key);
const bool valid = verifier.verify_message(message, signature);

const auto raw = PK_Signature_Options().with_externally_computed_prehash();
PK_Signer digest_signer(key, rng, raw);      // exactly 32 little-endian digest bytes
PK_Verifier digest_verifier(*public_key, raw);
```

Default message operations always hash with the key's explicit table. An optional hash name must be `OZMST285-ALG2-EXPLICIT`; externally supplied prehashes may omit that name but must have exactly 32 bytes, including when fragmented. No context, padding, salt, deterministic-signing or DER option is silently ignored. Invalid raw-input finalization/overflow resets that input; verification returns false for a short digest or malformed signature. Signing RNG failure propagates after finalizing/resetting the message state. Existing primitive methods and raw encodings remain available.

`algorithm_identifier`, ASN.1 public/private-key exports and signature AlgorithmIdentifier requests throw because the production profile is unavailable. Raw public/private exports retain SEC1 uncompressed / 32-byte big-endian scalar formats. The classes and their header remain internal prototypes; no PKCS8/X.509/CSR support or stable upstream API is claimed. `estimated_strength()` is zero for the arbitrary explicit parameters. The deprecated legacy EC backend caveat remains.

Windows validation passes 351 targeted assertions, including 75 signature checks. The four-library raw-signature harness now exercises the native Botan wrappers and passes all 72 directed comparisons, 72 alteration rejections and six corrupt/truncated corpus rejection runs. Linux validation of these wrappers also passes 351 targeted assertions on Ubuntu 22.04/GCC 11.4. The native-wrapper interoperability runner passes 12 Botan/OpenSSL mutual checks plus 24 checks of Windows Bouncy Castle signatures, with corresponding alteration rejections. The 2,136 deterministic digest/MAC/mode comparisons still match Windows. The changed module/test files were compared byte-for-byte with committed `8f334c1` before recording this result. Java/.NET were not run natively on Linux; older dated records retain their earlier scope.

## O‘zMSt 270 algorithm 1 explicit-session module: 2026-11-20

Module `ozmst270_alg1` provides internal `OZMST270_Alg1` through Botan's `BlockCipher` interface. Its constructor requires `OZMST270_Alg1_Schedule::AnnexA_Left83` or `Clause_Right83`; there is no default. The key is exactly 64 bytes `K || Kf`, the block is 32 bytes, and key-derived state uses secure memory. New objects retain the interpretation and are unkeyed. Clearing removes key material; a content-invalid rekey (such as a short session expansion) invalidates the old key. Key-length errors follow Botan's base-class validation before the key schedule is entered. No OpenSSL dependency is introduced.

When module `cbc` is enabled, internal `OZMST270_Alg1_CBC(schedule, direction)` wraps Botan's native CBC implementation with mandatory 32-byte IVs and `NoPadding`. Empty input is supported in both directions, including an empty final buffer after complete-block updates. Finishing, including a failed partial final, requires a new explicit IV before reuse. Reset/rekey also removes the active IV. Process accepts complete blocks; finish rejects a partial final block. The raw block API inherits Botan's full-block buffer contract.

```
OZMST270_Alg1 cipher(OZMST270_Alg1_Schedule::AnnexA_Left83);
cipher.set_key(key_k_plus_kf); // 64 bytes
cipher.encrypt_n(input, output, blocks); // each block is 32 bytes

OZMST270_Alg1_CBC cbc(OZMST270_Alg1_Schedule::AnnexA_Left83, Cipher_Dir::Encryption);
cbc.set_key(key_k_plus_kf);
cbc.start(iv); // exactly 32 bytes
cbc.finish(message); // secure_vector, complete total block length, no padding
```

The required interpretation selection carries forward the source conflicts documented in the review packet `reference/README.md`: rotation direction, state-dimension notation, compact versus expanded mixing, and substitution prose versus detailed procedure. `AnnexA_Left83` reproduces the supplied Annex A CBC known answer. Neither interpretation is assigned a production OID. Short expansions are rejected rather than padded by an undocumented rule. Automatic 32-byte-key Kf derivation/refresh remains unsupported until its hash/profile policy is explicit.

Validation on Windows GCC 15.2 and Ubuntu 22.04 GCC 11.4: 381 targeted Botan assertions pass, including 30 new algorithm 1 checks for the official CBC result and inverse, both interpretations, in-place multi-block processing, key lifecycle, fresh objects, invalid sizes/content/interpretations, strict CBC IV/state handling, partial finals and empty input. The 192-case independently generated reference corpus matches native Botan and OpenSSL EVP in both directions, with different streaming splits. Both runners reject a corrupted expected ciphertext and a 191-case truncated corpus. Corpus/generator/checksums and commands are in the review packet's `interop/README.md`.

The arithmetic is ported from our independently written ozmstprov core and shares that implementation's variable-time limitations; Botan/OpenSSL agreement alone is regression evidence. The Python reference uses a separate dia-transform matrix formulation and the published intermediate states. Public API/factory review, authoritative source interpretation, side-channel hardening, functional-key policy and the remaining library/algorithm tracks remain open. This does not claim production readiness or full normative conformance.

## Signature algorithm 1 integer core

`OZMST286_Alg1` now implements both modes and full integer hash/retry arithmetic.
Windows passes 434 new assertions (815 combined selected assertions) and three
malformed-corpus subprocess checks. See `OZMST286_ALG1.md` for API, source edition
and limits. Native key/operation adapters and message/wire profiles remain open.

Fresh Linux export `591af59` also passes all 815 selected assertions, the 607
block assertions (with overlap as documented), and all three new malformed-corpus
checks. See `OZMST286_ALG1.md` for exact source/runtime scope and reproduction.

## Algorithm 1 native keys and operations

OZMST286_Alg1_PublicKey/PrivateKey now provide explicit BE prototype native
PK_Signer/PK_Verifier, prime-validated imports and both key-generation modes.
Windows passes 1,734 selected assertions including 919 new native checks and
five malformed-oracle subprocesses. See OZMST286_ALG1_NATIVE.md for exact source,
transport, validation and remaining production profile/security gates.

Fresh Linux export e64a90b passes the same 1,734 selected assertions (919 new
native checks), all five new native-oracle rejections and the earlier integer/
block regressions. See OZMST286_ALG1_NATIVE.md for exact scope and overlaps.
