/* O'zMSt 270 algorithm 1 key preparation, caller-supplied hash bindings only.
 * Botan is released under the Simplified BSD License (see license.txt)
 */
#ifndef BOTAN_OZMST270_ALG1_KEYS_H_
#define BOTAN_OZMST270_ALG1_KEYS_H_
#include <botan/secmem.h>
#include <functional>
#include <span>
namespace Botan {
/** Callbacks receive borrowed snapshots and exactly 32 writable output bytes.
 * Return 32 on success; exceptions propagate. They must protect retained copies.
 * These are explicit bindings, not default hashes, production OIDs or a refresh
 * schedule. Native block/EVP expansion validation remains a separate operation.
 */
using OZMST270_Alg1_Initial_Hash =
   std::function<size_t(std::span<const uint8_t>,std::span<uint8_t>)>;
using OZMST270_Alg1_Refresh_Hash =
   std::function<size_t(std::span<const uint8_t>,std::span<const uint8_t>,std::span<uint8_t>)>;
/** 32-byte input: K || H(K); 64-byte input: owned copy, no hash invocation. */
secure_vector<uint8_t> prepare_ozmst270_alg1_keys(
   std::span<const uint8_t> input, const OZMST270_Alg1_Initial_Hash& hash);
/** Keep K, replace Kf with explicit keyed hash(K,previous Kf). No IVs/counters. */
secure_vector<uint8_t> refresh_ozmst270_alg1_keys(
   std::span<const uint8_t> input, const OZMST270_Alg1_Refresh_Hash& hash);
}
#endif
