# Ozmst algorithm 2: generic EC backend

Updated 2026-12-09. This guide describes the implementation validated at
`dd1f949`, including the generic backend, modern custom-group registration and
ECDH follow-ups. It supersedes the earlier progress notes in this file.

## Supported domain and dependency boundaries

The `ozmst286_alg2` module requires `pcurves_generic`; it does not require
`legacy_ec_point`. The supplied Annex B cofactor-one test domain and the
separate cofactor-four test domain both use generic arithmetic. Generic groups
support equal machine-word field/order widths even when their bit lengths
differ. Generic instances carry a public positive 32-bit cofactor.

The Ozmst signature module retains its narrower source-specific domain checks:
256-bit field, 255/256-bit subgroup order, cofactor one through four, group and
public-point validation, and the existing numerical exclusions. Generic-backend
support does not relax those Ozmst checks. Legacy EC remains optional for other
parameter widths unsupported by the generic backend; no previously supported
domain was dropped. These changes assign no production Ozmst OID or PKI profile.

## Public decoding and scalar arithmetic

Public SEC1 compressed-point decoding retains the 3-modulo-4 shortcut and adds
a bounded Tonelli-Shanks path for supported primes congruent to 1 modulo 4.
Its nonresidue search uses candidates 2 through 255, matching the prior decoder
policy. This variable-time path decodes public points; it is not used for
private scalar multiplication or hash-to-curve.

Projective rerandomization maps a zero factor to one with the existing
conditional-assignment primitive, consuming the same number of RNG draws.
Scalar blinding uses multiples of the full group cardinality `q*h`, preserving
multiplication on points outside the prime-order subgroup. Small-order and
identity points have safe table handling. Unequal field/order bit lengths use
full affine-x reduction; the established equal-bit fast path remains.

Ozmst public subgroup validation checks `(q-1)Q == -Q` using a public scalar and
an unseeded RNG. Identity, off-curve and wrong-subgroup inputs remain rejected.
Nonce sampling limits and typed RNG-failure propagation remain in force.

## Modern registration and ECDH

The eight-argument `EC_Group::register_custom_group` overload accepts explicit
`p, a, b, Gx, Gy, q, h` and a caller-supplied OID without a deprecated constructor.
It checks supported field sizes, prime field/order, backend word widths,
positive 32-bit cofactor, nonsingularity, on-curve generator, exact Hasse interval
and generator order. Its large-prime-order bound makes the cardinality multiple
unique within the Hasse interval. The seven-argument overload retains the
cofactor-one and equal-field/order-bit contract.

For a generic group with a nontrivial cofactor, ECDH multiplies the public peer
point by `h` through the modern point API before the existing private-scalar
cofactor compensation. Malformed, identity and small-order peer inputs reject;
a subsequent valid operation still works. The optional legacy engine retains
its existing path. This does not assign application OIDs or establish a
production Ozmst key-exchange profile.

## Validation and its limits

The separate local review tree `ozmst-upstream-review/interop` retains the
source-bound reports and raw results. Tests below are already completed; a
subsequent documentation-only commit does not constitute a new test run.

| Configuration | Suites | Assertions |
| --- | ---: | ---: |
| Contribution, Linux, no legacy | 21 | 49,383 |
| Contribution, Windows, no legacy | 21 | 49,363 |
| Contribution, Linux, optional legacy | 41 | 232,789 |
| Contribution, Windows, optional legacy | 41 | 233,071 |
| Recorded integration, Linux, no legacy | 21 | 49,428 |
| Recorded integration, Linux, optional legacy | 41 | 233,144 |

The four contribution configurations were executed on December 7 and their
source, raw XML, binaries, fixtures and module selection revalidated on December
9. The recorded integration is `9d27fed` over official base `fbaae1b8`; it is not
an assertion about a future moving default branch. Each selected configuration
executes 24 modern registration checks, 10 cofactor-ECDH checks, 214 Ozmst
algorithm-2 assertions and 11 CI safeguards. Source and fixture checks are
recorded separately from assertion counts.

The recorded integration also passes a full auto-available Linux GCC 11.4
static/test build: 349 enabled modules, 579 default suites and 5,807,764
assertions, with no reported failures/errors/skipped cases. Eleven registered
PKCS11 suites are automatically excluded by upstream without an external
module. Twenty-five zero-assertion cases, including the `ocb_lazy_alloc` suite,
are disclosed separately and do not establish positive coverage. No long,
memory-intensive or online flags or external PKCS11/TPM hardware were used.
GOST, ECDH, ECDSA, ECGDSA, ECKCDSA, SM2 and Ozmst have positive checks.

Independent Python affine arithmetic verifies 288 backend products across
subgroup, off-subgroup, order-two and identity points in three RNG modes.
Separate ECDH checks cover 60 expected outputs and 36 rejection cases over 12
public scalar pairs. Modern-registration native Ozmst signing probes pass on
Windows/Linux. The old-ECDH control restores one prior translation unit in an
otherwise current build; it is not an entire old-library rebuild. Selected
backend translation-unit ASan/UBSan/leak checks leave dependency units
uninstrumented. Earlier failing regressions remain preserved in dated reports.

Primary evidence reports:

- `botan-cofactor-api-commit-validation-2026-12-09.json`
- `botan-cofactor-api-ecdh-validation-2026-12-07.json`
- `botan-cofactor-api-native-sign-linux-validation-2026-12-09.json`
- `botan-cofactor-api-native-sign-windows-validation-2026-12-09.json`
- `botan-full-native-validation-2026-12-09.json`
- `botan-cofactor-backend-commit-validation-2026-12-07.json`

These results do not prove whole-library constant-time behavior, all-platform
or all-option CI, Botan 4 compatibility, production parameter/ASN.1 bindings,
complete standards conformance, independent security review or upstream
acceptance. Dated entries in `OZMST.md` describe their historical source states.
