/* Botan is released under the Simplified BSD License (see license.txt) */
#ifndef BOTAN_OZMST285_ALG1_CHECKED_H_
#define BOTAN_OZMST285_ALG1_CHECKED_H_
#include <botan/hash.h>
namespace Botan {
/** Opt-in actual mixing-map key policy, using clause-second R.
 * Not normative DIA or production parameter/strength approval.
 * Key snapshot uses secure allocation; returned hash owns its state.
 */
std::unique_ptr<HashFunction> make_ozmst285_alg1_functional_hash(
   std::span<const uint8_t> key,std::span<const uint8_t> compression);
}
#endif
