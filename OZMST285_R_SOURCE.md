# Hash algorithm 1: R-source selection

Updated 2026-11-25. The supplied 285-named source is internally O'z DSt1106:2009.
Its section 5.1.2 / 6.2.1 selects the second element as R, while Annex A's
published intermediates and digest match the first byte instead. With the
published key c8 6e..., first-byte R=200 yields the published digest
55394f2d84fccd4d8d01d8fef756cd657ebecc3f96f81e5207767447de66e2b6;
second-byte R=110 yields the newly derived
 e89afe3194f916252a6f5c1be1a620fc0feb03ff2f1a091cfca9e4f7fcc5714a.

Both interpretations are now explicit. Historical prototype entry points retain
Annex-first behavior. New code should choose a source; selecting the second
byte is not a claim of complete normative key-generation/profile conformance.
Both reject odd selected R; clause-second also checks R in 10..120. Production
compression/OID/PKI mappings and complete initial key/matrix validation remain
open. No silent change to the published example or existing GOST defaults.

The required 80-record corpus is calculated independently with literal Python
modular inverses; it covers both choices, four keys/tables, empty input, block
boundaries and 1024 bytes. It is derived test evidence, not an official suite.
Copy/reset/streaming/owned parameters and malformed cases are checked. See the
separate review packet reference/OZMST285_R_SOURCE.md for source clauses,
observed results, reproduction and limitations. The 128-bit message/trailer
ambiguity remains unresolved; there is no full 128-bit library hash claim.

Use OZMST285_Alg1_256(key,table,OZMST285_Alg1_R_Source::AnnexA_FirstByte) or
Clause_SecondByte; r_source() reports it. The legacy two-argument constructor
remains the Annex-first alias. copy_state/new_object/clear retain the source.
This remains an internal API; no stable ABI or production factory is asserted.

Windows passes 2,866 selected assertions, including 891 new R-source assertions,
and 750 overlapping block assertions. Three malformed R corpora reject with
precise diagnostics. Native Linux passes the same suites and all prior rejection helpers; the three
new R-source corpus rejections pass on both platforms. The cached Windows
configure revision predates this code; source exports identify the tested code.
No new Botan sanitizer or full CI claim is made.
