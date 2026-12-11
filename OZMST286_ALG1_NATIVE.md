# Experimental native Botan algorithm 1 keys and operations

`OZMST286_Alg1_PublicKey` / `OZMST286_Alg1_PrivateKey` add native `Public_Key`,
`Private_Key`, `PK_Signer` and `PK_Verifier` integration to the independent integer
core. This internal API uses the same explicitly chosen BE prototype as the
OpenSSL adapter and shared Java oracle. It does not establish a production
ASN.1/OID profile or upstream acceptance.

## Explicit key/profile construction

Domain arrays contain p,q,R,g; public arrays y,z; private arrays x,u. Constructors
require an explicit 128-nibble S-box, an optional control R1, the mandatory enum
`OZMST286_Alg1_Nonce_Encoding::BE_Minimal`, and a validation RNG. No S-box or nonce
encoding is selected implicitly. An absent control chooses no-session mode.

The native constructor checks prime p/q with a 128-bit primality-test error target,
structural group/order relations and nonidentity subgroup public values. Resource
bounds are p=256..4096 bits, q=255..256 bits. These checks do not certify approved
strength or production parameters. Annex A's 1021-bit p is a numerical fixture,
not a software production default under the source's p>2^1023 requirement.

The private constructor derives its public key from supplied x,u. x>1 and
u>=1 are required below q; u=1 is permitted only for the source's public-generator
special case, which remains the caller's mode responsibility. Generation has a
mandatory `public_generator` boolean: true chooses u=1; false chooses u uniformly
in 2..q-1; x is uniformly in 2..q-1. RNG failure propagates instead of returning a
partial key. `generate_another` retains the existing key's generator mode and
explicit profile. `check_key` checks primes/subgroup and private/public consistency.

Keys and operations own domain, scalar, table and control copies. Verification
operations/public-only extraction do not retain x/u. Operations remain independent
of the original key object's lifetime. Domain R/g and control can themselves be
secret in source-defined modes; verifier objects necessarily retain those
out-of-band values and must be handled according to that protocol's policy.

## Signature and byte conventions

Use default `PK_Signer` / `PK_Verifier` options for streaming message hashing, or
`PK_Signature_Options().with_externally_computed_prehash()` for exactly 32 prehash
octets. A named hash option must be `OZMST285-ALG2-EXPLICIT`. Prehash input is
bounded across updates; short/oversize input is rejected and its buffered state
is reset for the next operation. Unsupported hashes, context/padding/salt/prehash
transform/DER/provider options are rejected by the option reader. The
always-deterministic option is acknowledged according to Botan's contract.

The message hash and nonce hash use the key's owned explicit table. The 32 digest
bytes are interpreted as unsigned BE. The exact integer m+(1+mR)c is encoded in
minimal unsigned BE (zero is one zero byte), hashed with the same explicit-table
algorithm 2 digest, and the 32 hash bytes become the BE nonce integer. The core
implements hash-zero c+=2 and all equation retries, with a 128-attempt bound.
Deterministic signing does not request randomness from the `sign` RNG argument;
key generation and validation still require a functioning RNG.

With P=ceil(bits(p)/8), Q=ceil(bits(q)/8), signatures are r[P]||s[Q] and optional
y1[P], fixed-width BE. Verification checks exact length and canonical subgroup/
integer ranges. Default `PK_Signer` operations reuse/reset input after finishing;
message and raw paths implement the same profile. Size metadata matches the
selected session mode; estimated security strength remains conservatively 0.

`raw_public_key_bits()` contains only y[P]||z[P], with no domain/control disclosure.
`raw_private_key_bits()` returns x[Q]||u[Q] in a secure vector. Reimport requires
explicit domain/profile arguments. These transports are deliberately identified
prototypes, not SPKI/PKCS8. The ASN.1 identifier and encoded public/private key
methods throw Not_Implemented. No generic factory/OID, CSR, certificate, PFX or
key-store mapping is registered.

## Source and limits

The supplied 286-named PDF internally identifies itself as O‘z DSt 1092:2009.
`OZMST286_ALG1.md` records the independent equations/reference. The native adapter
currently selects the unkeyed algorithm 2 hash profile; keyed hardware/hash-
algorithm-1 adapters are separate work. Secure integer storage and cleanup do not
guarantee all runtime copies are erased or make this variable-time implementation
constant-time. Security review, production profile and full standards conformance
remain open. Source standards PDFs are not redistributed.

The mandatory Java oracle fixture is
`src/tests/data/pubkey/ozmst286-alg1-be-java.vec`, canonical LF SHA-256
`ec5bdd6a0efc08855aaa342d920becdc7aae980ca1066ddd2686c6517ef3a326`.
These are derived prototype profile cases, separate from the official no-session
Annex example. Session cases do not claim to be published official vectors.
Validation results are recorded below only after the corresponding run completes.


## Windows validation

GCC 15.2/MinGW x64 passes all 1,734 selected assertions, including 919 new native
key/signature assertions. The native operation source also passes Wall/Wextra/
Wpedantic/Werror syntax checks. All 40 Java/OpenSSL oracle nonce hashes and full
signature octets match. Five signature/nonce/truncated/malformed/missing-table
oracle subprocesses reject with expected status and diagnostic.

Tests exercise both generator modes and generate_another mode retention, key
validation/ownership/operation lifetime, public/private raw values, deterministic
signing without sign-time RNG access, generator RNG failure, streaming/empty/raw
reuse, short/oversize prehash recovery, unsupported options and missing production
encodings. These counts are assertions, not additional official test vectors.
Native Linux validation is recorded separately after a committed-source run.


## Native Linux validation

Fresh committed-source export `e64a90b` passes all 1,734 selected assertions on
Ubuntu 22.04 x64/GCC 11.4, including all 919 new native-key/profile checks. The
40 Java/OpenSSL oracle nonce hashes and exact signature octets match. Five native
signature/nonce/truncated/malformed/missing-table oracle subprocesses reject with
expected status and diagnostic; the three existing integer-corpus rejection
checks also pass. The block suite passes 607 assertions (560 existing GOST plus
47 overlapping O‘zMSt block/CBC checks); these overlap the selected run.

The checkout identifies itself as Botan 3.14.1 unreleased. This is local prototype
validation, not a released/accepted Botan feature. Reproduce with the review
packet's updated `interop/linux-botan-check.sh`, which exports current HEAD,
records its revision and runs both oracle rejection helpers. Observed root:
`/tmp/ozmst-validation.VY3ASB/botan`; temporary retention is not guaranteed.

This milestone establishes scoped native API/key-generation/runtime behavior.
It does not establish production PKI serialization, keyed-hash variants,
constant-time/security review, all-platform upstream CI or upstream acceptance.
