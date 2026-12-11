/* Botan is released under the Simplified BSD License (see license.txt) */
#ifndef BOTAN_OZMST286_ALG1_GENERATE_H_
#define BOTAN_OZMST286_ALG1_GENERATE_H_
#include <botan/bigint.h>
#include <botan/rng.h>
#include <botan/exceptn.h>
#include <array>
#include <functional>
namespace Botan {
/** Numerical module policy only; no physical hardware or hash profile implied. */
enum class OZMST286_Alg1_Module_Policy { SoftwareHybridHardware=1, SpecialHardware=2 };
struct OZMST286_Alg1_Generation_Config {
   size_t p_bits=0,q_bits=0;
   OZMST286_Alg1_Module_Policy module_policy=static_cast<OZMST286_Alg1_Module_Policy>(0);
   size_t max_candidates=0,max_modulus_candidates=0,max_random_draws=0;
};
class OZMST286_Alg1_Generation_Limit final : public Invalid_State {
   public: explicit OZMST286_Alg1_Generation_Limit(std::string_view message) : Invalid_State(message) {}
};
class OZMST286_Alg1_Generation_Cancelled final : public Invalid_State {
   public: OZMST286_Alg1_Generation_Cancelled() : Invalid_State("OZMST domain generation cancelled") {}
};
/** Owned numerical result. R/g/h may be sensitive under the caller's protocol.
* BigInt/secure allocator cleanup is not a complete runtime erasure guarantee.
*/
struct OZMST286_Alg1_Generated_Domain {
   std::array<BigInt,4> domain; // p,q,R,g
   BigInt h,cofactor;
   size_t candidates,random_draws;
   OZMST286_Alg1_Module_Policy module_policy;
};
using OZMST286_Alg1_Generation_Progress=std::function<bool(size_t,size_t)>;
/** Bounded source 1092:2009 numerical construction; variable-time prototype.
* Sampling is an implementation choice. Every configuration field and RNG must
* be explicit; zero/default fields reject. Config is snapshotted before callbacks.
* No production OID, approved strength, hardware or keyed-hash profile is supplied.
*/
OZMST286_Alg1_Generated_Domain generate_ozmst286_alg1_domain(
   OZMST286_Alg1_Generation_Config config,RandomNumberGenerator& rng,
   const OZMST286_Alg1_Generation_Progress& progress={});
}  // namespace Botan
#endif
