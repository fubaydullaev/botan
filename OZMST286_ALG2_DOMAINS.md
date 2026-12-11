# Algorithm 2 numerical domain and subgroup checks

The supplied intended 286 source is internally O'z DSt 1092:2009. Section 5.2.3
requires prime p>2^255 (with an implementation-selected upper bound), prime
2^254<q<2^256, nonzero order-q generator, cardinality w=h*q with h>=1 and w!=p,
j different from 0/1728 and p^i mod q!=1 for i=1..B with B>=31. This prototype
selects a 256-bit field cap and B=31. It does not assign production parameters,
OIDs, ASN.1, CSR or PFX encodings.

The Ozmst constructor now applies its p/q/cofactor and special-j criteria to
all groups, including builtin groups which generic EC_Group::verify_group
trusts immediately. It uses the genuine h*q cardinality in the exact Hasse
bound and excludes anomalous and small-embedding-degree groups. Under this
p/q policy only h=1..4 fits, and q>4*sqrt(p) makes the candidate multiple of q
in the Hasse interval unique. Generic group verification supplies mathematical
primality, nonsingularity and generator-order checks for external groups;
builtin mathematical parameters remain the library's trusted constants.
Generic EC_Group behavior is unchanged, including ordinary secp256k1 use by
other algorithms. The Ozmst constructor specifically excludes its j=0.

Cofactor-four groups are now admitted. Modern affine deserialization through
the legacy backend checks curve membership, which alone does not prove q*Q=0.
The Ozmst valid_public_key method adds EC_Group::verify_public_element, including
full subgroup checks. Raw/message verification, native key construction and
check_key use it. Signing and existing r||s/raw-digest conventions are unchanged.
The module already requires legacy_ec_point; its existing public-point order
check is reused. This retains the acknowledged deprecated-backend dependency
and requires maintainer API review; it is not a replacement with hidden OpenSSL
arithmetic or a claim of constant-time security certification.

The new result case in the existing ozmst286_alg2 suite uses the common seven
mathematical fixtures (hash recorded in source): two admissible groups and five
excluded for 255-bit p, anomalous cardinality, embedding degree two and
j=0/1728. The fixture math was independently checked with Python/OpenSSL.
They are derived regression cases, not additional official vectors or Ozmst
production parameter assignments. Native cofactor-four key creation, scalar-one
public key, raw/prehash signing and low-level/native off-subgroup rejection are
checked. A separately named builtin secp256k1 test confirms the generic trusted
group path cannot bypass Ozmst admissibility. No production OID is inferred.

The scoped command requires the domain result case by name with positive
assertions; the old signature case alone is insufficient. Six helper safeguards
include this check. Initial Windows GCC validation passes all 20 required
suites, with 102 assertions in ozmst286_alg2. Broader fresh compiler/native
results are recorded separately. Generic mode-test totals vary with random
prefix lengths, and zero-assertion entries for unavailable generic algorithms
remain identified rather than counted as executed algorithms.

## Bounded scalar sampling (2026-11-30)

The Ozmst algorithm 2 module now uses a local rejection sampler built on Botan's
EC_Scalar deserialization. Each candidate uses the subgroup bit length, is neither
zero nor >=q, and is not reduced modulo q. One budget of 128 candidate draws is
shared across all signature r/s retries. Private-scalar generation uses the same
sampler with a fresh budget, including the native PrivateKey constructor through
its existing validated-domain helper. This is resource policy, not a new standard
parameter. It does not bound validation RNG calls, point-blinding RNG calls, or a
caller RNG implementation that blocks internally. Generic EC scalar/math code is
unchanged. Candidate storage uses secure_vector and source failures propagate
without alternate randomness; timing/side-channel review remains separate.

A pre-fix controlled probe demonstrated that 128 zero candidates followed by one
on draw 129 produced a valid signature in the legacy backend. The required
bounded-scalar RNG test case covers rejection and k=1 equations in both admitted
test groups, signing/key candidate exhaustion, source exceptions, forced s=0,
and native message/prehash failure/reset/recovery. Stateful Botan operations reset
consumed message input after failure and remain reusable; this is a different API
contract from the managed wrappers' requirement to initialize again.
