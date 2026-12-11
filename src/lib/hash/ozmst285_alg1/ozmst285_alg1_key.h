/* Botan is released under the Simplified BSD License (see license.txt) */
#ifndef BOTAN_OZMST285_ALG1_KEY_H_
#define BOTAN_OZMST285_ALG1_KEY_H_
#include <botan/secmem.h>
#include <botan/rng.h>
#include <botan/exceptn.h>
#include <span>
namespace Botan {
/** Explicit functional policy, not normative DIA or production approval.
 * Report/attempt counts are key-derived; avoid logging secrets. Variable-time.
 */
enum class OZMST285_Alg1_Key_Width { Nibbles128=4, Bytes256=8 };
struct OZMST285_Alg1_Key_Report {
   bool r_in_range;
   size_t left_rank,right_rank;
   bool functional_valid() const { return r_in_range && left_rank==16 && right_rank==16; }
};
struct OZMST285_Alg1_Generated_Key {
   secure_vector<uint8_t> key;
   size_t attempts;
};
class OZMST285_Alg1_Key_Limit final : public Invalid_State {
   public:
      explicit OZMST285_Alg1_Key_Limit(size_t attempts) : Invalid_State("Functional key attempt limit"),m_attempts(attempts) {}
      size_t attempts() const { return m_attempts; }
   private: size_t m_attempts;
};
OZMST285_Alg1_Key_Report inspect_ozmst285_alg1_key(std::span<const uint8_t> key,OZMST285_Alg1_Key_Width width);
/** Trusted caller CSPRNG; explicit limit 1..65536. Every full-key entropy request
 * counts including range rejection. RNG exceptions propagate. Candidate and
 * matrix buffers use secure allocation; no full caller/runtime erasure claim.
 * No implicit width, RNG, security strength or production profile.
 */
OZMST285_Alg1_Generated_Key generate_ozmst285_alg1_key(
   OZMST285_Alg1_Key_Width width,RandomNumberGenerator& rng,size_t max_attempts);
}
#endif
