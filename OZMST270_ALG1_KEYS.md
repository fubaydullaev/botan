# Explicit algorithm 1 functional-key preparation

Updated 2026-11-25. Experimental C++ helper in `src/lib/block/ozmst270_alg1/ozmst270_alg1_keys.h`.

```cpp
auto first = Botan::prepare_ozmst270_alg1_keys(key32, initial_hash);
auto next = Botan::refresh_ozmst270_alg1_keys(first, refresh_hash);
```

Pass explicit callbacks; no hash/profile default is installed. Prepare accepts
32 bytes (K || initial_hash(K)) or 64 bytes (owned K || Kf copy; no hash call).
Refresh requires 64 bytes and calls refresh_hash(K,previous_Kf), retaining K.
Every hash must return exactly 32 output bytes. Refresh timing, fresh CBC IVs and
peer synchronization belong to the caller's protocol. Cipher initialization
remains separate and may reject unsupported short session expansion material.

The source is the supplied 270:2024 sections 5.2.2.1.1 / 5.5. The necessary
production 256-bit keyed-hash binding is unresolved; this helper does not choose
HMAC, truncation or a production OID to resolve it. The shared transcript's
SHA-256/HMAC-SHA-256 bindings are TEST examples only, not official vectors.

Four keys, three material states and both schedule interpretations produce
24 independent-reference block outputs. Mandatory fixtures also exercise the
actual helper/cipher boundary. Callback argument order, output-length rejection,
invalid inputs before callbacks, ownership and failure/cleanup are tested.
See the separate review packet reference/OZMST270_KEY_PREPARATION.md and
interop/README.md for source revisions, exact observed results and limitations.

This is local implementation evidence, not production certification, an EVP/JCA/
PKI mapping, complete CI or upstream acceptance. Variable-time arithmetic and
managed/runtime/caller memory copies still require security review.

Callbacks receive borrowed spans and return a byte count. Owned buffers use
secure_vector with scoped cleanup. This API is internal and not a stable API
commitment. Retained callback/caller copies remain the caller's responsibility.

Verified at corrected layout commit 88ee1ef (implementation 812ecae): Windows
and fresh native Linux pass 1,975 selected assertions and 750 block assertions,
including the same 143 new helper assertions in both groups. Three corrupted/
truncated/malformed transcript processes reject precisely on each platform.
Old integer/native-key/domain rejection helpers pass. No Botan sanitizer or
full CI is claimed. The custom fixture lives under src/tests/data/ozmst, outside
the generic block-vector parser inputs. Windows cached configure revision
metadata predates the code; the fresh native source export pins this revision.
