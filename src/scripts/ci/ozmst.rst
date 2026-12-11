Scoped O‘zMSt compatibility automation
=====================================

This repository-contained command builds a minimized static Botan library and
its real test executable outside the source checkout. It selects all 15 O‘zMSt
suites, three existing hash API controls, and the existing block/mode regression
suites. AES is explicitly enabled for algorithm 2 reuse. No Styx code, external
review checkout, OpenSSL runtime, source PDF, token or application server is used.

Requirements: Python 3.9+, Ninja and a C++20-capable GCC or Clang compiler. The
workflow defines Windows UCRT64 and Linux x86_64 jobs for both compilers::

  python src/scripts/ci/ozmst.py --output /absolute/new-output --cc gcc
  python src/scripts/ci/ozmst.py --output /absolute/new-output --cc clang --compiler /absolute/clang++
  python -m unittest discover -s src/scripts/ci -p test_ozmst_ci.py -v

Output must be new and outside the checkout. ``--compiler`` and ``--ninja`` can
select explicit executable paths. The compiler directory is added to the child
PATH so Windows runtime dependencies can be found. Build products, test copies
and reports stay under the requested output directory; nothing is installed.

Fixture line endings
-------------------

Botan's generic vector parser expects canonical LF files on Linux. Feeding a
Linux test executable directly from a CRLF Windows checkout rejects the carriage
returns as input syntax, as observed during the baseline probe. That failed probe
is not counted as algorithm validation or hidden by the harness.

The command makes a private copy of test data. Only ``.vec`` files have CRLF
converted to LF; hex values, BOMs, lone CR bytes and every other file type remain
untouched. The original fixtures are never edited. Each source/copy SHA-256 and
whether normalization was applied is recorded. Source and private-copy hashes are checked again
after testing. A canonical source export requires no such conversion, while a
Windows checkout produces the same canonical vector bytes. A harness test proves
that binary fixtures and original files remain byte-identical.

Executed-test checks
--------------------

The effective build must contain every explicitly requested module, and
``--list-tests`` must contain all 20 required suite identifiers. Tests run with an
explicit data directory and one test thread, producing Botan's native XML report.
The report must contain exactly those suites, nonempty executed testcases,
consistent counters, zero failures/skipped/error cases and positive assertion
counts for each required suite. At least 6,000 assertions must execute.

Existing AES-128/192/256 block-vector results must be positive in the actual
block-cipher suite. Positive CBC and CFB results for each key size must appear in
the mode suite; mode evidence cannot substitute for a block-cipher result.
This exercises existing AES/mode implementations rather than adding new AES code.

Generic regression suites include vector entries for algorithms absent from the
minimized build. Botan represents these as notes with zero assertions, not
executed cryptographic checks. Their count is recorded separately; this command
does not claim those entries as exercised algorithms. Required O‘zMSt suites must
all execute positive assertions, and their own mandatory corpus-count checks
remain active. Assertion counts overlap and are not extra official vectors.

Five harness tests cover empty/missing/zero-assertion reports, failed/skipped cases,
wrong AES evidence, real child failures despite success text, and source/binary
fixture preservation. Logs, XML and ``validation.json`` retain compiler details,
commands/status, effective suite counts, binary hash and data provenance. Failures
write an incomplete report. Long failure lines are bounded on the console while
the complete diagnostic remains in the log.

Defined workflow and limits
---------------------------

The separate ``ozmst.yml`` workflow pins official action commits, uses read-only
repository permissions and checkout without persisted credentials. It defines
Ubuntu 24.04 GCC/Clang and Windows Server 2022 MSYS2 UCRT64 GCC/Clang jobs. Only
logs/XML/reports are retained; no binaries, fixture keys, source PDFs or dependency
caches are uploaded. Adding this file does not push code or dispatch hosted jobs.
The existing upstream workflows remain unchanged.

This is scoped compatibility automation, not full Botan CI, current hosted-job
results, production O‘zMSt profiles or a conformance/security certificate. The
full 128-bit message framing, normative/keyed-hash/PKI mappings, deprecated GOST
dependency/API review, secret lifecycle/side channels and upstream acceptance
remain separate roadmap gates. The new helper/tests follow Botan's BSD-2-Clause
license. No proprietary implementation is copied or rebranded.

Recorded local execution
------------------------

Source d02832a240af8ef383d218442d349504461c804c passes all 20 required
suites on Windows GCC 15.2 and Clang 21.1.7, and a fresh canonical native Linux
GCC 11.4 build. The O‘zMSt suites execute 5,892 assertions in every run. Including
existing AES/GOST/hash/mode controls, totals are 49,986 (Windows GCC), 49,535
(Windows Clang) and 49,205 (Linux GCC). Existing generic mode tests choose random
prefix/offset lengths and check each byte; their differing recorded DRBG seeds
explain differing assertion totals. Counts are regression assertions, not new
independent official vectors. All required suites execute positive assertions.

Each XML report contains 132 result entries: 35 with positive assertions and 97
zero-assertion notes for algorithms excluded from the minimized build. Those 97
entries are recorded explicitly, not claimed as exercised algorithms. AES block,
CBC and CFB controls at all three key sizes have positive results in their
respective suites. All five harness tests pass on Windows and native Linux.

The native export audits 4,349 regular source files and one symlink unchanged
after execution. Retained root: ``/var/tmp/ozmst-botan-canonical-ci.OKnHdm``.
Exact commands, compiler/binary/data hashes, XML and scope are in the separate
roadmap workspace's ``interop/botan-scoped-ci-validation.json``. The raw-CRLF
baseline probe failed and is recorded separately; passing runs use the documented
private canonical data copies. actionlint 1.7.12 validates the workflow. No hosted
job, Linux Clang, other architecture, full Botan suite or production profile is
claimed by these local executions.


Algorithm 2 domain admissibility now has a required named result case within
``ozmst286_alg2``. It must execute positive assertions; an old signature-only
suite cannot replace it. The new source checks also apply to trusted builtin
groups, and cofactor-four native/raw public keys receive full subgroup checks.
See ``OZMST286_ALG2_DOMAINS.md``. Six helper safeguards now pass; earlier five-test
records remain evidence for their original revisions. This does not close
production serialization, deprecated dependency/API, full platform or security
review gates.

The algorithm 2 selection additionally requires the named bounded scalar RNG
case to execute positive assertions. Seven local harness safeguards now reject
missing RNG/domain cases as well as earlier inventory/execution errors. This
checks the Ozmst module's rejection-sampling budget, not generic EC RNG policy or
production conformance. See OZMST286_ALG2_DOMAINS.md for the exact exclusions.
