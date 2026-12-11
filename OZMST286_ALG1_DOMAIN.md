# Experimental algorithm 1 numerical domain generator

The internal ozmst286_alg1_generate API adds a bounded construction satisfying
supplied 1092:2009 sections 5.2.1–5.2.2 numerical constraints. Its supplied source
filename says 286-2024. Sampling is an implementation choice, not a prescribed
standard prime-generation algorithm, approved domain, OID or hardware/hash profile.
The module remains internal, variable-time and subject to security/API review.

```cpp
Botan::OZMST286_Alg1_Generation_Config config{
   1024, 256, Botan::OZMST286_Alg1_Module_Policy::SoftwareHybridHardware,
   65536, 2048, 1048576};
auto generated = Botan::generate_ozmst286_alg1_domain(config, caller_rng);
// generated.domain is p,q,R,g; h/cofactor/counters are separate provenance.
```

All fields must be explicit; zero/default configuration rejects before entropy.
SoftwareHybridHardware requires 1024..4096 p bits; SpecialHardware requires
256..4096 p bits. q is 255 or 256 bits and must be narrower than p. Numerical
special-hardware sizing does not implement a physical module or the unresolved
256-bit keyed-hash binding. Callers retain their module/protocol policy separately
when using the returned numerical domain with a native key API.

The configuration is passed by value, preventing callback changes to caller
configuration from affecting an operation. RNG is caller-owned and referenced
only during generation. There is no implicit alternate source. Each operation
starts its own budget: 1..65536 total candidates, 1..65536 modulus trials per order
and 1..4194304 physical RNG calls. Singleton-interval and rejected raw draws count.
Limits are implementation controls, not standard parameters. Exhaustion throws
OZMST286_Alg1_Generation_Limit; a false optional progress callback throws
OZMST286_Alg1_Generation_Cancelled. RNG exceptions propagate without substitution.
No partial result returns. Progress reports candidate/draw counts before candidate
sampling and before publishing a complete result.

Uniform range sampling masks unused high bits and rejects values outside the
interval, without modulo reduction. Exact-width odd q candidates are followed
by p=2tq+1 candidates drawn from the complete admissible cofactor interval. Small
intervals are sampled without replacement; the per-order bound then resamples q.
Trial division precedes 64 caller-sampled Miller–Rabin bases using Botan BigInt
modular arithmetic. R is sampled in [1,q-1]; natural h in [1,p-1] excludes singular
images. The multiplicative isomorphism derives g, rejecting identity/invalid
q-order results. The existing independent integer-domain API also validates the
structural group relation before return.

The returned object owns its BigInts, h/cofactor, policy and counts. R/g/h may be
sensitive. Sampler stack bytes are scrubbed by a scoped cleanup guard on normal
return, limits, cancellation and populated-buffer RNG exceptions. BigInt secure
allocator cleanup helps release owned data, but CPU/runtime/caller copies and
complete secret erasure are not guaranteed. This is not a constant-time or
production certification claim. Native keys still assert zero approved strength.

The 64-round composite-acceptance bound is at most 2^-128 per candidate under
independent uniform bases, not for the entire generation procedure. Across 65536
candidates a union bound is at most 2^-112. Controlled entropy traces deliberately
use public TEST values, not CSPRNG samples or statistical security evidence.
Independent prime checks in tests add evidence, not primality certificates.

## Verification scope

The new test suite requires both reference-controlled entropy traces, covering
software 1024/256-bit and special-hardware-sized 256/255-bit domains. It compares
all p/q/R/g/h/cofactor values and counts with the independent Python construction.
Cases include small-factor and Miller–Rabin composite rejection, exhausted small
cofactor intervals, singular/identity rejection, extra raw sampler rejection,
resource exhaustion, early/final cancellation and configuration changes during
callbacks. Typed populated-buffer RNG failures propagate without fallback.

System-RNG software domains additionally exercise fresh generation, independent
Botan probable-prime checks, native private/public keys and PK_Signer/PK_Verifier
for both generator and session modes. Changed messages reject. The policy chooses
numerical bounds only; table, nonce encoding and message profile remain explicit
in the existing native key constructor.

Windows/GCC15 and a fresh native Linux/GCC11 export of
1c47317b887f7ffc1643e42744499c0c2fd15c8b each pass 1,832 selected assertions,
including 98 new generator checks. Both also pass 607 block assertions, which
include 47 overlapping OZMST checks and 560 existing GOST checks; do not sum them
as independent official vectors. Three altered-expected/truncated/malformed
entropy traces reject with precise exit status/diagnostic on both platforms.
Native earlier integer/native-key rejection helpers also remain green.

Observed fresh native root: /tmp/ozmst-validation.H8NKJx/botan. Its source was
exported from the recorded commit before configuring/building. The Windows build
uses the same committed implementation but retains configure-time metadata naming
its prior f5de699 revision; that version string is not evidence of the source
revision. Source hashes below and the native archive identify the new code.
No Botan sanitizer or full upstream CI run is claimed for this milestone.

Reproduction: interop/linux-botan-check.sh now selects ozmst286_alg1_generate and
runs the new malformed-trace helper. The separate Windows target is botan-test.exe.
Current implementation/test SHA-256 values:
 The
module feature date advances to 20261124. No upstream acceptance, production
parameters/PKI encoding, physical hardware/hash binding or broad CI/security review
is established by this internal prototype.

- src/lib/pubkey/ozmst286_alg1/ozmst286_alg1_generate.cpp: 3bf26e94cf51322133693d7b6f707d0b863b385646b56868fe13cc8a7091d56c
- src/lib/pubkey/ozmst286_alg1/ozmst286_alg1_generate.h: 04a444c128d6a655cfdee138316790f8dd4833433c29fce308a9f7544901a16e
- src/tests/test_ozmst286_alg1_generate.cpp: 52fabc745595b67de87aaefd311337cee20abf291b1bd0749e0e0dba82a94cf9
