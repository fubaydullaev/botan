/* Botan is released under the Simplified BSD License (see license.txt) */
#ifndef BOTAN_OZMST285_ALG1_128_H_
#define BOTAN_OZMST285_ALG1_128_H_
#include <botan/secmem.h>
#include <span>
namespace Botan {
/** Explicit block transform, not a complete hash/MAC or original-key approval.
 * Four 16-byte inputs; high-nibble-first 4x8 layout. Literal second-nibble R is
 * even/in 4..10. Returns next state[16] || sensitive next round key[16]. No
 * trailer policy, wire format, production OID or constant-time claim.
 */
secure_vector<uint8_t> ozmst285_alg1_128_transform(
   std::span<const uint8_t> state,std::span<const uint8_t> block,
   std::span<const uint8_t> round_key,std::span<const uint8_t> original_key);
}
#endif
