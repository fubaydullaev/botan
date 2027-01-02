# Candidate Ozmst profile evidence checks

This shared tool does not install a national parameter table or register a
production OID. It inspects local public DER/PEM certificate and CSR metadata
and compares it to an explicitly provided candidate profile. No private keys,
certificate subject values, public-key bytes or signature bytes are printed.
The checker does not contact the network or verify signatures or trust chains.

Run the synthetic tests:

    python -B contrib/ozmst-profile/test_profile_evidence.py

Inspect a public PKCS#10 or X.509 sample (choose its actual type):

    python -B contrib/ozmst-profile/profile_evidence.py --kind csr --sample sample.csr
    python -B contrib/ozmst-profile/profile_evidence.py --kind certificate --sample sample.cer

Provide `--profile path/to/profile.json` to check explicitly supplied numerical
parameters and, optionally, compare the sample's encoding. The file must
contain `source` (authority, document, reference strings), `curve` (oid, p,
a, b, q, gx, gy unsigned hex strings, h integer), `hash` (oid, sbox_hex:
128 explicit K1..K8 bytes), optionally `cipher` with the same fields,
`signature_profile_oid`, and `pki` with separate `public_key` and `signature`
entries. Each PKI entry specifies `oid`, `parameter_der` (complete lowercase
hex DER, or JSON null for absent), `encoding` (raw, octet_string, or
der_integer_pair), and either exact `payload_bytes` or maximum
`integer_bytes` for the pair. All identifiers must be specified explicitly.

The checker exercises the previously implemented numerical domain bounds
(256-bit field, 255/256-bit order, cofactor 1..4), probable-prime, generator and
subgroup checks, substitution byte range, and exact sample OID/parameter
DER and public-key/signature payload shape. It reports possible octet-string
and integer-pair shapes without inferring which one an issuer intends.
These checks do not verify authority, security, certificate signatures,
private-key encoding or production-profile approval. The test profile is
synthetic and its illustrative OID association must never be used as a
production mapping.

## Outstanding authoritative data

The published OID names give identifiers, not the underlying numerical curve
or S-box definitions. We still need the authoritative tables and binding
rules for A/B/C/D and XchA/B/C, hash test/A, cipher test/A, and combined
signature test/A/B/C/D; the exact DER AlgorithmIdentifier, SPKI, PKCS#8,
signature and CMS encodings; and public issuer test specimens with expected
verification results. The 128-bit hash text describes 16-byte message
blocks, two 32-byte trailers and two trailer blocks. It requires clarification
of the actual serialized trailer sequence, checksum modulus and byte order.
The explicit-trailer adapter in the crypto forks accepts a caller-selected
32- or 64-byte byte sequence and does not assign a production interpretation.

Sources checked on 2026-12-21 include the locally retained standard text, the
[2026 research paper](https://al-fargoniy.uz/index.php/journal/article/view/1399)
and the [official E-IMZO documents page](https://e-imzo.soliq.uz/documents/).
None of these observations establishes a complete authoritative profile.
The supplied standards PDFs and CNG code are excluded.

## Published research interpretation of 128-bit framing

Orif Allanov's 2026 cryptanalysis of Ozmst 285:2024 algorithm 1 (pp. 259–260)
describes two trailer blocks, checksum reduction modulo the block width,
big-endian length encoding and initialization from the first block. This
supports studying a two-trailer 128-bit interpretation alongside the
literal 256-bit trailer widths in the standard text. The paper also reports
cryptanalytic concerns about the 128-bit mode.

The research-only helper emits a 32-byte trailer: 16-byte bit length followed
by 16-byte checksum. It counts the original message length, zero fills a
partial final block, and reduces the checksum modulo 2^128. The caller
explicitly chooses the checksum byte order for both block interpretation
and serialization; the reviewed research does not settle this detail.

    python -B contrib/ozmst-profile/framing128.py message.bin --checksum-byte-order big
    python -B contrib/ozmst-profile/test_framing128.py

The result can be supplied to existing explicitly framed crypto adapters.
The cases are independent serialization tests, not official known-answer
vectors. The helper selects no default production profile and makes no
claim of deployment security or authoritative OID binding.

Source: https://al-fargoniy.uz/index.php/journal/article/view/1399

## Public GOST reference comparison

RFC 4357 sections 11.1, 11.2 and 11.4 publish GOST reference parameters
under the original Russian OIDs. The numerical catalog contains six curve
identifiers (including exchange aliases), two digest S-boxes and five
cipher S-boxes. S-box nibbles are unpacked and transposed into K1..K8 row
order, and the curve cofactor is inferred from the Hasse interval and q.
Exact numerical matches can be compared against any explicitly supplied
candidate profile. An equal value does not establish an Ozmst OID binding.

    python -B contrib/ozmst-profile/reference_compare.py --profile candidate.json
    python -B contrib/ozmst-profile/reference_compare.py --sample sample.cer --kind certificate
    python -B contrib/ozmst-profile/test_reference_compare.py

The certificate shape check compares the RFC 4491 structural convention,
including an encapsulated 64-octet public key, two parameter OIDs, a raw
64-octet signature, and omitted signature parameters. It does not infer
coordinate or scalar byte order from lengths. The public RFC 4491 section
4.2 example certificate uses its original GOST OIDs and has a verified
self-signature with little-endian x||y, big-endian s||r and a little-endian
digest integer. The test fixture's TBSCertificate digest was computed
with the explicit RFC 4357 CryptoPro hash table using the independent
libsodium digest implementation. The Python arithmetic checks the fixture
and rejects two altered inputs. No certificate trust-chain validation or
national-profile assignment is implied.

Sources: https://www.rfc-editor.org/rfc/rfc4357 and
https://www.rfc-editor.org/rfc/rfc4491#section-4.2.

Independent native checks exercised all six original RFC curve identifiers
with the three private scalars 1, 2 and q-1 and six boundary digest values:
108 generated signatures verified and 108 zero-signature inputs rejected.
The same companion verified the public RFC 4491 signature after explicit
byte-order conversion, and the public Annex C test-table fixture exactly
matches RFC 4357 digest TestParamSet. These are scoped reference checks. The five RFC cipher tables each passed 16 direct-reference block comparisons and decryption round trips (80 each).

## Public specimen candidate search and legacy E-IMZO evidence

The public ImzoKit SDK's legacy mobile hash vectors identify the CryptoPro
digest table. Independently hashing its published eleven byte-input tests with
our native explicit-table implementation matched ten with RFC 4357 digest
OID 1.2.643.2.2.30.1; the test table 1.2.643.2.2.30.0 matched none. The
empty-message case differed: the current explicit-table implementation
absorbs an extra zero block, while the public SDK expects the conventional
two-trailer empty digest. This is a legacy compatibility observation; it
does not identify a production Ozmst 285:2024 parameter OID. Existing
explicit-table API behavior has been preserved.

Source: https://github.com/ulugbek-erkinov/imzokit/blob/8c9ede17ffa19aac0b3da774cab51ccef68a190a/spec/vectors/ozdst1106.json

For a public DER CSR or self-issued X.509 certificate, the candidate search
uses the supplied Ozmst-enabled libsodium library to hash the actual signed
DER using both RFC 4357 digest tables. It enumerates the four distinct
reference curves (retaining the aliases), raw or OCTET STRING key
encodings, coordinate order and byte order, raw or DER pair signature
encodings, scalar order and digest integer byte order. It accepts matches
only after curve/subgroup validation and signature verification.

    python -B contrib/ozmst-profile/candidate_pki_search.py --sample public.csr --kind csr --libsodium path/to/libsodium.dll
    python -B contrib/ozmst-profile/test_candidate_pki_search.py

The synthetic CSR has explicitly invented national OID associations for
testing and contains no real subject identity. Its digests were calculated
using the native explicit-table hash implementation. No private key,
subject attributes, public key values or signature bytes from an input
specimen are printed. A match is evidence about that specimen and the
finite reference catalog; no match may mean the specimen uses another
curve, table, encoding or algorithm. Certificate chain trust and national
production assignments are outside this search.

Public E-IMZO download and documentation pages and the government-issued
certificate registry law were reviewed. No publicly downloadable,
independently authenticated Ozmst 2024 DER specimen or numeric production
crosswalk was established by that search. Existing standards PDFs are
local and are excluded from the published test artifacts.

Reproduce the legacy vector comparison using the pinned public JSON linked
above (download it separately):

    python -B contrib/ozmst-profile/check_legacy_hash_vectors.py --vectors ozdst1106.json --libsodium path/to/libsodium.dll

The synthetic CSR and RFC 4491 public certificate each produced a single
verified candidate combination in a full-message native digest run:
CryptoPro-A/XchA alias pair, CryptoPro digest table, wrapped little-endian
x||y public key, raw big-endian s||r signature, little-endian digest integer.
Only the RFC sample has an independently published GOST encoding.

## Explicit legacy empty-message compatibility

The five crypto implementations expose an explicit two-trailer empty-input
choice. Existing explicit-table constructors/functions and test registrations
retain the extra zero message block for an empty input; all other input
lengths produce identical outputs under the two choices.

- GOST OpenSSL provider: supply uint `ozmst-empty-block=0` with the explicit
  digest initialization parameters, along with the caller's S-box.
- Bouncy Castle Java: `new OZMST285Algorithm2Digest(sBox, false)`.
- Bouncy Castle C#: `new OzMSt285Algorithm2Digest(sBox, false)`.
- Botan: `OZMST285_Alg2_Explicit(sbox, false)` (internal explicit prototype).
- libsodium: `crypto_hash_ozmst285_alg2_ex(..., 0)` or
  `crypto_hash_ozmst285_alg2_final_ex(..., 0)`; the original API retains mode 1.

The Java and C# choice is immutable per digest instance, copied when
creating a copy and retained by reset. Botan new-object and copy operations
preserve the mode. The EVP setting is copied with the context and may be
selected during explicit initialization. The libsodium streaming mode is
selected at finalization without changing the state structure.

The public legacy E-IMZO vector comparison can now be run with the
explicit native option:

    python -B contrib/ozmst-profile/check_legacy_hash_vectors.py --vectors ozdst1106.json --libsodium path/to/libsodium.dll --legacy-empty

The explicit CryptoPro table matches all eleven public legacy examples
with mode 0. Mode 1 retains its earlier empty digest and matches ten.
This interoperability choice does not bind the national 2024 hash OID;
the caller must continue to supply an explicit table.

Source: https://github.com/ulugbek-erkinov/imzokit/blob/8c9ede17ffa19aac0b3da774cab51ccef68a190a/spec/vectors/ozdst1106.json

Additional production research (2026-12-22): Presidential resolution PQ-293,
Appendix 2 topic 7, schedules research and implementation of asymmetric
parameter-generation algorithms through 2028. The 2026 Xayitov/Isakov paper
reports research curve construction under Ozmst 286 requirements. These
materials contain no official association of specific national production
curve OIDs with numerical parameters. The public legacy digest evidence
also does not establish the 2024 S-box assignments.

Sources: https://lex.uz/docs/-7067656 and
https://spaceknowladge.com/index.php/JOISR/article/download/6420/6653/12013

## TC26 reference expansion and cross-library interoperability

The extended catalog adds the 256-bit TC26 A curve from RFC 7836 Appendix
A.2 (cofactor four) and the original TC26 B/C/D OIDs from RFC 9215
Appendix C, whose numerical domains equal CryptoPro A/B/C respectively.
The base RFC 4357 catalog remains available separately. The public
specimen scanner now searches five distinct numerical domains under ten
original reference identifiers, preserving aliases. The profile comparator
reports TC26 numerical matches separately. No national Ozmst alias is
assigned. The 2024 national production bindings remain unverified.

The test-only `tc26-cases.vec` contains 36 cases across TC26 A–D with
three deliberately public scalar values and three digest boundary values.
`tc26-signatures.vec` contains 180 generated signatures from the five
independent OpenSSL, Botan, Java, C# and libsodium implementations. The
actual backends completed 900 verification operations and 3,600 invalid
scalar rejections. The standalone Python test independently verifies all
180 signatures and checks the case and participant inventory.

    python -B contrib/ozmst-profile/test_tc26_reference.py
    python -B contrib/ozmst-profile/test_tc26_signature_exchange.py

The public legacy digest corpus `legacy-hash-interop.vec` encodes the
eleven pinned ImzoKit inputs as exact bytes or a deterministic 100,000-byte
pattern. The five actual backends passed all eleven in both compatibility
modes (110 checks). Language-specific runners are included in their
respective crypto forks, with the shared native Python runner available
in every fork. The original-policy empty digest is intentionally
different; all nonempty outputs coincide.

    python -B contrib/ozmst-profile/test_legacy_hash_interop.py --libsodium path/to/libsodium.dll

The C/C++ and managed runners need the Ozmst-enabled provider or the
appropriate fork build. They take the shared vector file as their first
argument. The signature exchange uses public synthetic scalars and
previously verified scoped native/managed backend builds; this evidence
does not establish full upstream test-suite coverage or PKI trust.

Sources: https://www.rfc-editor.org/rfc/rfc7836#appendix-A.2
and https://www.rfc-editor.org/rfc/rfc9215#appendix-C.

## Synthetic PKI signature exchange

The public test corpus contains 180 complete objects produced from 36
synthetic TBS/content inputs with five real signature backends: 60
PKCS#10 CSRs, 80 X.509 certificates (issuer and leaf pairs), and 40
attached CMS SignedData objects with an external signer certificate.
This exercises issuer-key verification, CMS issuer-and-serial binding
and both raw and OCTET STRING public-key encapsulation. Every profile
contains an explicitly selected TC26 reference curve and CryptoPro
digest table. The national OIDs used in these fixtures are deliberately
test-only associations; they must not be used as production mappings.

The narrow explicit verifier checks exact algorithm identifiers,
signed DER/content, signer subgroup membership and signature arithmetic.
It supports direct attached CMS id-data with one signer, no signed
attributes, and a separately supplied signer certificate. It verifies
the certificate issuer name; certificate signatures are tested separately.
It does not perform certificate trust or policy validation.

All 180 synthetic objects verify independently with the native explicit
digest adapter. All extracted signatures were tested through the five
actual cryptographic backends (900 positive, 3600 boundary rejections).
The 36 exact signed-message digests matched all five backends under
both empty-message modes (360 comparisons). OpenSSL and Java/C# ASN.1
PKI parsers each completed 180 byte-for-byte structural DER round trips;
Botan's generic recursive DER decoder also completed 180. These scoped
backend comparisons used the retained verified builds. They do not
establish automatic native national PKI algorithm registration.

    python -B contrib/ozmst-profile/test_pki_exchange.py --libsodium path/to/libsodium.dll
    python -B contrib/ozmst-profile/test_legacy_hash_interop.py --libsodium path/to/libsodium.dll --vectors contrib/ozmst-profile/pki-hash.vec --count 36
    python -B contrib/ozmst-profile/prepare_pki_exchange.py export --output local-test-folder

The language-specific digest runners take pki-hash.vec and the expected
count 36. The language-specific DER runners consume the generated
pki-der.vec file. The prepare/assemble actions generate the test TBS
inputs and package public test signatures; pki-cases.vec and
pki-signatures.vec record the actual 36 cases and 180 signatures.
No certificate from a real person or an operational private key is
included. The published test scalars are deliberately synthetic.

Public structural specifications:
https://www.rfc-editor.org/rfc/rfc2986,
https://www.rfc-editor.org/rfc/rfc5280, and
https://www.rfc-editor.org/rfc/rfc5652.
Public searches of the national algorithm and parameter OIDs yielded
no authoritative 2024 national curve, S-box or PKI profile assignment.

## Extended CMS, key containers and constrained certificate paths

The explicit-profile CMS verifier supports attached or detached id-data
with one signer, direct signatures or DER signed attributes. It validates
contentType and messageDigest, optional signingTime syntax, attribute
uniqueness and canonical SET ordering, and signs/verifies the universal
SET tag encoding as required by RFC 5652. The caller supplies detached
content and the external signer certificate; missing or mismatched content
and signer identity are rejected.

The bounded leaf-first path checker verifies exact issuer names, validity
intervals, pinned self-signed root, CA BasicConstraints and path length,
KeyUsage keyCertSign if present, and each certificate signature. It requires
a single explicit profile and rejects unsupported critical extensions.
Revocation, full RFC 5280 name/policy constraints and application trust
stores remain outside this prototype.

The synthetic PrivateKeyInfo uses a caller-selected algorithm identifier
and a wrapped 32-byte little-endian scalar. This is an explicitly chosen
test encoding. PKCS8 encryption uses PBES2/PBKDF2-HMAC-SHA256 with AES-256-CBC
and PKCS7 padding. PFX v3 contains one encrypted shrouded private-key bag,
three public X.509 certificate bags, matching localKeyId and an RFC 7292
SHA-256 password integrity MAC. The MAC is verified before key decryption
and the decoded private scalar is checked against the leaf public key.
No operational private keys are included; the fixture password and
private scalars are deliberately public synthetic values.

The shared fixture contains 180 signed objects (60 certificates, 120 CMS
objects, 60 detached), 20 three-certificate chains, and 20 encrypted
PKCS8/PFX sets. All five backend signature implementations verified 900
extracted signatures and rejected 3600 invalid scalar inputs. The 52
exact content/DER hashes passed both modes in all five backends (520
comparisons). OpenSSL, Java/C#, and Botan reproduced 720 DER encodings.
OpenSSL standard PKCS8/PFX APIs, Java/C# parsers with standard crypto,
and the Botan and libsodium native AES adapters decrypted all 20 key
sets. The actual MAC and association checks were exercised.

    python -B contrib/ozmst-profile/test_extended_pki.py --digest path/to/libsodium.dll --aes path/to/libsodium.dll
    python -B contrib/ozmst-profile/prepare_extended_pki.py export --output local-test-folder

The Botan AES bridge is selected explicitly with --botan-bridge (and
--runtime-dir if a Windows runtime DLL directory is required). The
OpenSSL and BC key-container interop runners consume exported
key-containers.vec. The digest runners take extended-hash.vec and the
expected count 52; DER runners consume exported extended-der.vec.
The prepare/assemble actions reproduce synthetic container creation
with freshly generated salts and IVs. The published signatures and
test cases record actual scoped backend exchanges.

This is a constrained interoperability implementation with explicitly
selected test mappings. It does not register national private-key
encoding, certificate trust or production OID defaults. Multiple CMS
signers, embedded signer-certificate/CRL sets, arbitrary content types,
full certificate-path policy and actual hardware/application integration
are still separate work.

Sources: https://www.rfc-editor.org/rfc/rfc5652,
https://www.rfc-editor.org/rfc/rfc5208,
https://www.rfc-editor.org/rfc/rfc7292, and
https://www.rfc-editor.org/rfc/rfc5280.

## Multiple signers and revocation interoperability

The explicit-profile CMS verifier now accepts multiple issuer-and-serial
signers with embedded X.509 certificates and direct complete CRLs. All
signers must validate, roots must be provided independently, and CRL
issuer, validity, signature, key usage and revoked serials are checked.
The corpus contains 36 signature cases and 180 signatures from the five
existing backend implementations, assembled into 20 two-signer groups
with attached, detached and revoked variants.

    python -B contrib/ozmst-profile/test_multi_cms.py --digest path/to/libsodium.dll

This fixture checks valid attached/detached CMS, revoked signers, wrong
content, absent trust, duplicate signer IDs, corrupted CRLs and expired
CRLs. The Java PKIX test bridge uses the standard BC path validator on the
same public synthetic certificates and CRLs (40 accepted, 20 revoked).
The separate application operator test exercises CSR creation, enrollment
verification and tamper rejection (20 each). The OpenSC test fixture
exercises a synthetic PKCS#11 raw-signing session with explicit test key
and vendor mechanism, including size queries, retry and logout.

The bridge registrations are process-local, with synthetic numeric
profiles only. The portable verifier supports bounded direct chains and
direct complete CRLs; generalized CMS certificate choices, indirect/delta
CRLs and all path-policy combinations are outside its scope. Physical
token drivers and deployed CA/signing servers require separate validation.
National curve, S-box and PKI production assignments remain unverified.
Sources: https://www.rfc-editor.org/rfc/rfc5652 and
https://www.rfc-editor.org/rfc/rfc5280.

## Additional certificate-path policies and CRL formats

The portable explicit-profile verifier processes complete version 1 and
version 2 CRLs, numbered direct complete/delta pairs, reason codes,
invalidity dates, and key identifiers. It validates both CRL signatures
and validity intervals, requires matching delta/base issuer and authority
key identifiers, rejects incompatible numbering, and processes
removeFromCRL for certificate holds. Unsupported scopes and indirect
CRLs fail closed in this portable verifier.

    python -B contrib/ozmst-profile/test_crl_formats.py --digest path/to/libsodium.dll --signer path/to/ozmst286.dll

The signed fixtures are generated with the published public synthetic
keys and four explicit TC26 candidate curves. They cover version 1
complete CRLs, delta revocation/removal, missing bases, mismatched
authority identifiers, zero CRL number, corrupted signatures, permanent
revocation and unsupported scopes.

The Java application adapter uses BC's standard PKIX validator for
explicit policy, policy mapping, anyPolicy inhibition, DNS name
constraints, delegated CRL issuers, indirect and delta CRLs, and target
constraints. The Java regression exercised 140 valid and 180 invalid
cases. All registrations and numeric curve mappings are synthetic.
The OpenSC dynamic fixture tests the vendor mechanism using a public
scalar, with key discovery, non-exportability checks, signature-size
queries, repeated initialization and independent EC verification.
A physical token and deployed CA/signing-server tests remain pending.

Recent research on O‘zMSt 286:2024 discusses candidate domain generation
and verifiability of international curves. These publications and the
Uzbek draft cryptographic-module requirements do not establish national
production OID assignments or production S-box tables.

References:
- https://www.rfc-editor.org/rfc/rfc5280
- https://spaceknowladge.com/index.php/JOISR/article/view/6421
- https://spaceknowladge.com/index.php/JOISR/article/view/6420
- https://project.tris.uz/doc-list/226

## Native PKIX interoperability with explicit synthetic OZmst profiles

The test adapter verifies the original certificate/CRL signatures with
the experimental OZmst provider and runs OpenSSL's standard X509_STORE
path engine. On OpenSSL 3.6, automatic legacy key decoding is disabled.
The harness explicitly decodes the public key and attaches it through
the existing API, verifies both complete DER and TBS remain byte-identical,
and registers the test-only ASN.1 signature methods within the process.
It never suppresses path validation errors. The optional Botan build
uses Botan's explicit digest and signature primitives with the same
OpenSSL path engine, without loading the OZmst provider.

    g++ -std=c++20 -Wno-deprecated-declarations openssl_policy.cpp -lcrypto -o openssl-policy.exe
    ./openssl-policy.exe /path/to/provider-module-directory multi-cases.vec policy-cases.vec

For the Botan cryptographic backend, compile with
-DOZMST_BOTAN_BACKEND, Botan's public/internal include paths and its
OZmst-enabled static library as well as libcrypto. On Windows, link
ws2_32, bcrypt, crypt32, advapi32 and userenv if required by the Botan
build. Pass unused as the first runtime argument in this mode.

The regenerated Java corpus has 280 actual policy cases with signed
Freshest CRL distribution information on the complete CA CRL. Both
native backends accepted 120 and rejected 160, including delta and
delegated indirect revocation. Each also accepted 20 target usage
checks and rejected 80 wrong usage, wrong trust, certificate tamper
and CRL tamper cases. OpenSSL requires the signed Freshest CRL
advertisement before selecting a delta CRL. The earlier Java/C# corpus
without that extension is retained in Git history. No network CRL
retrieval is needed; all CRLs are supplied locally.

The optional Botan mode uses OpenSSL's path policy and revocation
engine. Botan's own PKIX implementation has separate limitations
around delegated CRLs and certificate policy processing. Neither
test profile mapping establishes a national production default.

## Standalone Botan PKIX and direct delta CRLs

Botan's native Path_Validation_Policy now exposes public_key_for for
applications with explicit, caller-configured SubjectPublicKeyInfo
profiles. The default still uses Botan's standard certificate key
decoder. Certificate, CRL and OCSP signatures continue through Botan's
existing signature verification and key/hash policy checks; an unavailable
key fails validation. The synthetic OZmst test override is process-local
and registers only its public test signature identifiers.

The native PKIX::check_crl overload accepts an already validated path
and explicit complete and delta CRL pairs. It verifies base and delta
signatures, issuer, scope, authority key identifier, number compatibility,
current validity and full reason coverage. A delta may release a
certificate hold; a permanent revocation cannot be cleared by this
bounded implementation. Delta-only and future-dated entries are
rejected. The CRL parser accepts removeFromCRL only within a critical
delta CRL and the standalone is_revoked method requires a complete CRL.

Build Botan with the x509, ozmst286_alg2, ozmst285, system_rng, hex,
pcurves_generic, rsa, ecdsa, emsa_pkcs1, emsa_pssr and sha2_64 modules enabled. With the resulting build
directory's public and internal includes, compile and run:

    g++ -std=c++20 -I/path/to/build/include/public -I/path/to/build/include/internal botan_native_pkix.cpp /path/to/libbotan-3.a -o botan-native-pkix.exe
    ./botan-native-pkix.exe multi-cases.vec pkix.vec botan-delta.vec policy-cases.vec botan-policy-stress.vec

On Windows, link ws2_32, bcrypt, crypt32, advapi32 and userenv as required
by the Botan build. The delta corpus can be regenerated using
prepare_botan_delta.py and the public native digest/signature companion:

    python -B prepare_botan_delta.py --digest /path/to/ozmst-digest.dll --signer /path/to/ozmst286.dll --output botan-delta.vec

The standalone test matrix accepted 40 complete-CRL paths, 20 delta hold releases, and 20 permitted DNS name cases. It rejected 80 revoked/tampered/untrusted paths, 180 invalid delta cases, and 40 excluded/out-of-scope DNS names. The native name-constraint engine processed the original OZmSt-signed certificates.

The store-based native path validator also processes indirect CRLs, verifies delegated signer paths to the selected trust anchor, and combines authenticated reason masks across complementary lists. Indirect and partitioned CRLs require explicit cRLSign key usage. The native corpus additionally checks 120 policy-and-revocation paths and 80 partitioned CRL cases (20 accepted, 60 rejected). The caller supplies the public test
profile and trusted path. No national parameter assignment is inferred.
The expanded Botan 3.15.0 build also passed all 32,472 selected existing X.509 and OZmSt tests.
References: https://www.rfc-editor.org/rfc/rfc5280 and https://www.rfc-editor.org/rfc/rfc9618.html

## Standalone certificate policy validation

Botan now processes the standard certificate policy mappings, constraints
and inhibit-anyPolicy extensions and validates their ASN.1 contents.
The RFC 9618 directed policy graph keeps one node per OID at each depth;
parents are shared and dead branches are ignored when calculating the
authority-constrained policy set. A caller may specify initial policy
OIDs and explicit-policy, mapping-inhibition and anyPolicy-inhibition
options with Path_Validation_Options::with_certificate_policies. For an
authenticated path, PKIX::certificate_policies returns the constrained
OID set or failure. It does not return policy qualifiers. The decoder
recognizes standard CPS URI and UserNotice qualifier syntax, preserves
decoded policy DER and rejects unknown critical qualifiers.

The native OZmst suite now also processes the existing 280 signed
policy-case paths: 60 accepted and 100 rejected policy/DNS cases, plus
120 paths whose certificate policies are valid before the separately
tested revocation decision. Deep signed paths with ten levels of
64 many-to-many mappings each passed eight positive and twelve negative
checks, including exact authority/user-policy sets, forbidden mapping,
wrong initial policy and tampered certificate. Regenerate these public
stress fixtures with:

    python -B prepare_botan_policy_stress.py --digest /path/to/ozmst-digest.dll --signer /path/to/ozmst286.dll --output botan-policy-stress.vec

The native NIST suite additionally covers 120 policy combinations with
decisions independently recorded from OpenSSL. The historical SHA-1/RSA
fixture trust settings are confined to that test. Existing BSI, NIST
and malformed constraint expectations were updated from the old
unsupported-policy errors to their verified outcomes. All 32,593
selected upstream X.509/OZmst regression checks passed.

Synthetic OZmst mappings remain caller-selected. Delegated indirect
CRLs, partial reason-mask accumulation and production profile discovery
remain pending. See https://www.rfc-editor.org/rfc/rfc9618.html and
https://www.rfc-editor.org/rfc/rfc5280.

### Same-name CA rollover with EJBCA complete CRLs

The bundled rotation.vec contains seven public synthetic certificates
and four signed DER CRLs in hex. Two independent software CA deployments
used the same subject DN. The link certificate binds the replacement
key to the old CA. Only the selected root is trusted in each check.
The test uses the final list's thisUpdate for reproducibility. Each
snapshot is evaluated individually, so acceptance with a historical CRL
does not establish freshness for a live deployment.

The ten controls check the original, current and unrelated paths,
a missing link, acceptance before revocation, rejection after revocation,
an unrelated same-name signer, and altered signatures on the link and
CRL. The foreign list must validate for its own leaf. The validator checks
specific status codes, including certificate revocation.

To recreate the input, use the two isolated EJBCA software-token
deployments described in the EJBCA fork's VerifyRotationRevocation
example. The linked directory contains old.pem, new.pem, link.der,
PreviousLeaf.pem, CurrentLeaf.pem, initial.crl, before.crl and after.crl.
The independent directory supplies new.pem, CurrentLeaf.pem and before.crl.
Use public synthetic evidence only and review any regenerated file before
sharing it. The synthetic OID assignments do not imply national approval.

    python rotation_evidence.py LINKED_DIRECTORY UNRELATED_DIRECTORY > regenerated.vec


    ./botan-native-pkix.exe multi-cases.vec --rotation rotation.vec

Rebuild the fork library first. The in-memory multi-CRL lookup retains
distribution-point matches for signer authentication. The singular
lookup still filters mismatched key identifiers. For this direct rollover,
the issuer is the pinned CA and a supplied, untrusted same-name CA link
must chain directly to it. The link binds the old SKI to its AKI and
the replacement SKI to the CRL AKI. Its public key must change and
permit CRL signing. The complete list must pass signature, extension,
scope, time and signer checks. This path excludes issuing distribution
points and certificateIssuer entries. A separate eleventh check supplies
the old list alongside the newer revoking list and requires revocation.
The rollover test uses complete lists. The separate delta and indirect
corpora do not prove combined rollover plus delta or indirect handling.

### Revocation of a replacement CRL signer

Run from contrib/ozmst-profile with the explicit test build described
above. The linked-lists.vec rows contain only synthetic public test data.
Each of 20 rows holds three DER certificates followed by 34 DER CRLs in
hex. Fields 0, 1 and 2 are the pinned CA, a same-name CA link signed by
that anchor, and the previous leaf. Indices 3 through 36 are the lists
referenced in the runner. The positive inputs include Freshest CRL on
the link and leaf. The .invalid distribution point is never contacted.
The validation time is 2026-12-22 00:00 UTC. All keys and parameter
associations are disposable test values.

The 49 cases per row distinguish target revocation from loss of the
signer's authority. They include complete and delta revocation of the
link by its original issuer, complementary reason masks, partial
coverage, a wrong signing key, incompatible releases, valid hold
removal, and stale-list fallback. Only the original root is trusted.
An intact leaf signature does not establish the CRL signer's status.


    ./botan-native-pkix.exe multi-cases.vec --linked-lists linked-lists.vec
    python -B prepare_botan_delta.py --rollover --digest /path/to/ozmst-empty.dll --signer /path/to/ozmst286.dll --output rebuilt.vec
    ./botan-native-pkix.exe multi-cases.vec --linked-lists rebuilt.vec

The issuer must be the pinned CA. The same-name link is untrusted
input. Its signature, identity, key identifiers, constraints and
validity are checked before the scoped validator checks the link's
revocation status independently. Both the original key and the
replacement key can report revocation of the link. A revoked link
produces CRL_SIGNER_REVOKED. An invalid applicable replacement delta
fails closed even if a prior key's clean list is available.

Rollover supports direct complete lists and reason-only partitions with
corresponding authenticated deltas. A named issuing distribution point,
a CA-only or user-only list, or an indirect list cannot by itself
authorize the replacement signer under this bounded rule. Use the
separate delegated path tests for indirect issuers. Each run passed
980 checks on 20 synthetic profiles. The validator reports CRL_CONFLICT
when different signed bodies share the selected signing key, scope,
list kind and number. Both orders cover conflicting complete and delta
lists, duplicate evidence and wrong signing keys. The corpus is generated with
fresh signatures, so compare outcomes rather than file hashes.

## Named CRL rollover

The offline named-lists.vec corpus covers 51 checks per synthetic profile
(1020 total). Both input orders cover indirect complete, delta and
reason-partition conflicts, duplicate lists and wrong-key alternatives. Only the original issuer is pinned. Cases include a same-name
replacement key, delegated CRL signing, independent signer status, named
distribution points, reason coverage and delta lists. Pass multi-cases.vec --named-rollover named-lists.vec to the native policy runner.

The fixtures use public test keys and reserved names. They establish no
production parameter assignments or hardware compatibility.

Run the native runner with multi-cases.vec --issuer-controls issuer-controls.vec
for 240 indirect CRL checks. Each profile has two valid cases, two revoked
cases and eight malformed cases. A malformed list must fail decoding or
validation. Reporting the target as revoked also fails that negative test.

### Signed algorithm parameters

Run the native test binary with multi-cases.vec --signed-parameters signed-parameters.vec.
The public synthetic records contain a zero-based domain index, variant
(0 absent, 1 explicit NULL, 2 different profile), type (0 CRL or 1 anchor),
and hex DER. Each six-row group uses a synthetic self-signed anchor.
The OpenSSL provider runner re-signed the altered bodies with test scalar
one. No private key file is required. The test authenticates each TBS
under the anchor profile before calling the X.509 signature check with
the declared algorithm. Expect 40 positive and 80 negative decisions over
20 synthetic profiles. These are test-only algorithm assignments.
