# Experimental O‘zMSt 286 algorithm 1 Botan integer API

`Botan::OZMST286_Alg1` is an internal explicit-domain arithmetic module. Its source
is the supplied 286-named PDF, internally O‘z DSt 1092:2009, sections 5.1.3/5.2.2/
6.2/6.3. No separately verified 2024 edition or production default is implied.

The constructor owns p,q,R,g values. It checks ranges, q dividing p-1 and the
generator's q-order relation. It does not certify primality, exact order for
arbitrary composite q or approved strength. Callers must supply a validated prime
domain. Annex A's 1021-bit p is a numerical test example, not a software production
default under the source's p>2^1023 requirement.

`public_key(x,u)` returns an array y,z. `sign_with_nonce(m,x,u,k,control)` returns
a vector r,s or r,s,y1. An absent optional control selects no-session mode; an
explicit positive R1 selects session mode. The allowed u=1 special case requires
a public generator, a mode decision for the caller. Explicit nonce failure raises
`Retry_Nonce` when the source requires advancing k.

`sign_digest(m,x,u,IntegerHash,control,max_attempts)` implements the full integer
nonce-hash/retry flow. The callback consumes the unreduced integer m+(1+mR)c and
returns a nonnegative <=256-bit integer. Zero hash advances c by two; equation
retries increment k modulo p and return to step 3, including zero at wrap without
rehashing. A finite positive attempt bound is required. Callback exceptions
propagate; bound exhaustion throws Invalid_State. The callback's byte encoding,
integer width and hash parameters are the caller's explicit profile choices.

`verify(m, public_key, signature, control)` requires canonical positive r<p, s<q,
nonzero r mod q and nonidentity q-subgroup public/session values. Malformed spans
and integer ranges return false. This is stricter than the source's bit-length-only
signature check. The exponentiation operation uses the multiplicative
isomorphism f_R(a)=1+R*a mod p, checked against the independent Python reference's
binary parametric powering formulation.

The integer core remains independent of key/profile adapters. Native key and
PK_Signer/PK_Verifier integration is now documented in OZMST286_ALG1_NATIVE.md. No ASN.1, PKCS8/SPKI/CSR, factory,
OID mapping or signature wire format is supplied. Algorithm 1 has different r/s
domain bounds; no existing equal-width DSA encoding is silently selected. The separate native adapter explicitly chooses the same BE prototype as EVP;
production ASN.1/profile work remains separate from the arithmetic core.

BigInt uses Botan's managed integer storage, but secure allocation/cleanup does
not establish constant-time behavior or guarantee every internal runtime copy is
erased. Arithmetic, generic exponentiation and control flow remain variable-time.
No security/side-channel review, production certification or upstream acceptance
is claimed. Source standards PDFs are not redistributed.

The required test data `src/tests/data/pubkey/ozmst286-alg1.vec` is identical to the
shared Python/OpenSSL/Bouncy Castle integer corpus, SHA-256
`b452db7a6db8bce736ab5a56cd183bb4829c33ad4d0adec52f8071dd6e90ea25`.
It contains 40 derived combinations of modes/controls, digests and u choices.
The unit test reproduces public keys/signatures, verifies expected values and
rejects changed digests/signatures/session values, noncanonical ranges and
truncated spans. It also exercises all four equation retry branches, modulo-p
wrap, hash-zero c+=2, exact integer hash input, callback errors/invalid output,
attempt bounds and invalid domains/private scalars. Session cases are derived
regressions: Annex A gives a published no-session example only. Tiny retry-test
domains are arithmetic-only and not security parameters. Validation results are
recorded below only after the corresponding run completes.

## Windows validation

The new suite passes 434 algorithm 1 assertions; the combined selected suite
passes 815 assertions under GCC 15.2/MinGW x64. Three altered/truncated/malformed
corpus subprocesses fail with expected status and diagnostic. The module requires
`numbertheory`; no runtime OpenSSL dependency is introduced. Native Linux results
are recorded separately after a committed-source build.

## Native Linux validation

A fresh committed-source export at `591af59` passes all 815 selected assertions
on Ubuntu 22.04 x64/GCC 11.4, including 434 algorithm 1 assertions. The block suite
passes 607 assertions: 560 existing GOST block checks plus 47 overlapping O‘zMSt
block/CBC checks. These counts overlap the selected run and must not be summed as
independent cases. Three altered/truncated/malformed corpus subprocesses reject
with expected status and diagnostic. The common corpus checksum is unchanged.

Reproduce with the separate review packet's `interop/linux-botan-check.sh`, which
now enables ozmst286_alg1 and invokes the malformed-corpus checker. Observed fresh
source/build root `/tmp/ozmst-validation.Mx2va6/botan`; temporary retention is not
guaranteed. The native module has no OpenSSL runtime dependency. This is scoped
module/regression validation, not full upstream CI, native algorithm 1 key/PK
interfaces, production byte profiles, security review or upstream acceptance.
