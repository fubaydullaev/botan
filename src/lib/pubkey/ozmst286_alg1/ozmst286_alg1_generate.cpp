/* Botan is released under the Simplified BSD License (see license.txt) */
#include <botan/internal/ozmst286_alg1_generate.h>
#include <botan/internal/ozmst286_alg1.h>
#include <botan/internal/scoped_cleanup.h>
#include <botan/mem_ops.h>
#include <botan/numthry.h>
#include <algorithm>
#include <utility>
#include <vector>
namespace Botan {
namespace {
using Config=OZMST286_Alg1_Generation_Config;
using Policy=OZMST286_Alg1_Module_Policy;
void validate(const Config& c) {
   if((c.module_policy!=Policy::SoftwareHybridHardware && c.module_policy!=Policy::SpecialHardware)
      || (c.q_bits!=255 && c.q_bits!=256) || c.p_bits<=c.q_bits || c.p_bits>4096
      || c.p_bits<(c.module_policy==Policy::SoftwareHybridHardware?1024:256)
      || c.max_candidates==0 || c.max_candidates>65536 || c.max_modulus_candidates==0
      || c.max_modulus_candidates>65536 || c.max_random_draws==0 || c.max_random_draws>4194304) {
      throw Invalid_Argument("Explicit OZMST domain policy/sizes/limits required");
   }
}
class Budget final {
   public:
      Budget(const Config& config,RandomNumberGenerator& rng,const OZMST286_Alg1_Generation_Progress& progress) :
         m_config(config),m_rng(rng),m_progress(progress) {}
      void candidate() {
         if(candidates>=m_config.max_candidates) { throw OZMST286_Alg1_Generation_Limit("Domain candidate bound exhausted"); }
         ++candidates;notify();
      }
      void notify() const {
         if(m_progress && !m_progress(candidates,draws)) { throw OZMST286_Alg1_Generation_Cancelled(); }
      }
      BigInt sample(const BigInt& upper) {
         const size_t bits=(upper-1).bits();
         const size_t length=std::max<size_t>(1,(bits+7)/8);
         std::array<uint8_t,512> bytes{};
         const scoped_cleanup cleanup([&] { secure_scrub_memory(bytes); });
         if(length>bytes.size()) { throw Invalid_State("OZMST domain sampling width exceeded"); }
         for(;;) {
            if(draws>=m_config.max_random_draws) { throw OZMST286_Alg1_Generation_Limit("Domain random draw bound exhausted"); }
            ++draws;m_rng.randomize(std::span(bytes).first(length));
            bytes[0]&=static_cast<uint8_t>(255U>>(length*8-bits));
            BigInt value{std::span<const uint8_t>(bytes).first(length)};
            if(value<upper) { return value; }
         }
      }
      size_t candidates=0,draws=0;
   private:
      const Config& m_config;
      RandomNumberGenerator& m_rng;
      const OZMST286_Alg1_Generation_Progress& m_progress;
};
bool probable_prime(const BigInt& n,Budget& budget) {
   constexpr std::array<size_t,15> small={2,3,5,7,11,13,17,19,23,29,31,37,41,43,47};
   for(const auto prime:small) { if((n%BigInt(prime)).is_zero()) { return false; } }
   const BigInt minus=n-1;
   BigInt d=minus;size_t s=0;
   while(d.is_even()) { d>>=1;++s; }
   for(size_t i=0;i<64;++i) {
      BigInt x=power_mod(budget.sample(n-3)+2,d,n);
      if(x==1 || x==minus) { continue; }
      size_t j=1;
      for(;j<s;++j) { x=(x*x)%n;if(x==minus) { break; } }
      if(j==s) { return false; }
   }
   return true;
}
size_t bounded_size(const BigInt& value) {
   // Callers first bound this to at most 65536, so word_at(0) is sufficient.
   return static_cast<size_t>(value.word_at(0));
}
}  // namespace
OZMST286_Alg1_Generated_Domain generate_ozmst286_alg1_domain(
   Config config,RandomNumberGenerator& rng,const OZMST286_Alg1_Generation_Progress& progress) {
   validate(config);Budget budget(config,rng,progress);
   BigInt p,q,cofactor;
   for(;;) {
      budget.candidate();
      q=(BigInt(1)<<(config.q_bits-1))+2*budget.sample(BigInt(1)<<(config.q_bits-2))+1;
      if(!probable_prime(q,budget)) { continue; }
      const BigInt denominator=2*q;
      const BigInt low=((BigInt(1)<<(config.p_bits-1))-1+denominator-1)/denominator;
      const BigInt high=((BigInt(1)<<config.p_bits)-2)/denominator;
      if(low>high) { continue; }
      const BigInt size=high-low+1;
      const size_t trials=size>BigInt(config.max_modulus_candidates)?config.max_modulus_candidates:bounded_size(size);
      const bool small=size<=128;
      std::vector<BigInt> available;
      if(small) { for(size_t i=0;i<bounded_size(size);++i) { available.push_back(low+BigInt(i)); } }
      bool found=false;
      for(size_t i=0;i<trials;++i) {
         budget.candidate();BigInt t;
         if(!small) { t=low+budget.sample(size); }
         else {
            const size_t index=bounded_size(budget.sample(BigInt(available.size())));
            t=available.at(index);available.erase(available.begin()+static_cast<std::ptrdiff_t>(index));
         }
         cofactor=2*t;p=cofactor*q+1;
         if(probable_prime(p,budget)) { found=true;break; }
      }
      if(found) { break; }
   }
   BigInt r=budget.sample(q-1)+1;
   const BigInt inverse=inverse_mod(r,p);
   if(inverse.is_zero()) { throw Invalid_State("OZMST noninvertible generated parameter"); }
   for(;;) {
      budget.candidate();BigInt h=budget.sample(p-1)+1;
      const BigInt image=(1+r*h)%p;
      if(image.is_zero()) { continue; }
      BigInt g=((power_mod(image,cofactor,p)-1)*inverse)%p;
      if(g.is_zero() || power_mod((1+r*g)%p,q,p)!=1) { continue; }
      (void)OZMST286_Alg1(p,q,r,g); // Independent structural/group API validation.
      budget.notify();
      return {{std::move(p),std::move(q),std::move(r),std::move(g)},std::move(h),std::move(cofactor),
              budget.candidates,budget.draws,config.module_policy};
   }
}
}  // namespace Botan
