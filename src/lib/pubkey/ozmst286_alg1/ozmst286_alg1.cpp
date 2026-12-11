/* Botan is released under the Simplified BSD License (see license.txt) */
#include <botan/internal/ozmst286_alg1.h>
#include <botan/numthry.h>
#include <utility>
namespace Botan {
namespace {
bool positive_below(const BigInt& value, const BigInt& upper) {
   return value.signum() > 0 && value < upper;
}
BigInt inverse(const BigInt& value, const BigInt& modulus) {
   auto result = inverse_mod(value % modulus, modulus);
   if(result.is_zero()) { throw Invalid_Argument("OZMST algorithm 1 noninvertible domain element"); }
   return result;
}
}  // namespace
OZMST286_Alg1::OZMST286_Alg1(BigInt p, BigInt q, BigInt parameter, BigInt generator) :
   m_p(std::move(p)), m_q(std::move(q)), m_parameter(std::move(parameter)), m_generator(std::move(generator)) {
   if(m_p <= 3 || m_q <= 2 || m_q >= m_p || (m_p-1) % m_q != 0 ||
      !positive_below(m_parameter,m_q) || !positive_below(m_generator,m_p)) {
      throw Invalid_Argument("Invalid OZMST algorithm 1 explicit domain");
   }
   if(!power(m_generator,m_q,m_parameter).is_zero()) {
      throw Invalid_Argument("OZMST algorithm 1 generator q-order relation failed");
   }
}
BigInt OZMST286_Alg1::multiply(const BigInt& a, const BigInt& b, const BigInt& parameter) const {
   return (a + (1 + a*parameter)*b) % m_p;
}
BigInt OZMST286_Alg1::power(const BigInt& a, const BigInt& exponent, const BigInt& parameter) const {
   auto base = (1+parameter*a) % m_p;
   auto e = exponent;
   if(e.signum() < 0) { base = inverse(base,m_p); e = -e; }
   // Multiplicative isomorphism, independently checked against the Python
   // reference's binary parametric-power formulation.
   return ((power_mod(base,e,m_p)-1)*inverse(parameter,m_p)) % m_p;
}
bool OZMST286_Alg1::member(const BigInt& a, const BigInt& parameter) const {
   return positive_below(a,m_p) && power(a,m_q,parameter).is_zero();
}
bool OZMST286_Alg1::check_public_key(std::span<const BigInt> public_key) const {
   return public_key.size()==2 && member(public_key[0],m_parameter) && member(public_key[1],m_parameter);
}
bool OZMST286_Alg1::valid_digest(const BigInt& digest) const {
   return digest.signum() >= 0 && digest.bits() <= 256 && digest < m_p;
}
void OZMST286_Alg1::check_private(const BigInt& x, const BigInt& u) const {
   if(x <= 1 || x >= m_q || !positive_below(u,m_q)) {
      throw Invalid_Argument("OZMST algorithm 1 private scalar outside range");
   }
}
void OZMST286_Alg1::check_inputs(const BigInt& digest, const BigInt& x, const BigInt& u,
                               const std::optional<BigInt>& control) const {
   check_private(x,u);
   if(!valid_digest(digest) || (control && !positive_below(*control,m_q))) {
      throw Invalid_Argument("OZMST algorithm 1 digest/control outside range");
   }
}
std::array<BigInt,2> OZMST286_Alg1::public_key(const BigInt& x, const BigInt& u) const {
   check_private(x,u);
   return {power(m_generator,x,m_parameter),power(m_generator,u,m_parameter)};
}
std::vector<BigInt> OZMST286_Alg1::candidate(const BigInt& m, const BigInt& x, const BigInt& u,
                                           const BigInt& k, const std::optional<BigInt>& control) const {
   const auto t = power(m_generator,-k,m_parameter);
   const auto r = multiply(m,t,m_parameter);
   const auto s1 = (k-r*x) % m_q;
   if((r % m_q).is_zero() || s1.is_zero()) { throw Retry_Nonce(); }
   const auto s = (s1*inverse(u,m_q)) % m_q;
   if(!control) { return {r,s}; }
   const auto r1 = (*control+(1+m_parameter*(*control))*r) % m_q;
   if(r1.is_zero()) { throw Retry_Nonce(); }
   const auto x1 = ((k-s*u*(*control))*inverse(r1,m_q)) % m_q;
   if(x1.is_zero()) { throw Retry_Nonce(); }
   const auto y1 = power(m_generator*inverse(*control,m_p),x1,m_parameter*(*control));
   return {r,s,y1};
}
std::vector<BigInt> OZMST286_Alg1::sign_with_nonce(const BigInt& digest, const BigInt& x, const BigInt& u,
                                                 const BigInt& nonce, std::optional<BigInt> control) const {
   check_inputs(digest,x,u,control);
   if(!positive_below(nonce,m_p)) { throw Invalid_Argument("OZMST algorithm 1 nonce outside range"); }
   return candidate(digest,x,u,nonce,control);
}
std::vector<BigInt> OZMST286_Alg1::sign_digest(const BigInt& digest, const BigInt& x, const BigInt& u,
                                             const IntegerHash& hash, std::optional<BigInt> control,
                                             size_t max_attempts) const {
   check_inputs(digest,x,u,control);
   if(!hash || max_attempts == 0) { throw Invalid_Argument("Explicit hash and positive attempt bound required"); }
   BigInt c=x, k=0;
   bool derive=true;
   for(size_t i=0;i<max_attempts;++i) {
      if(derive) {
         k=hash(digest+(1+digest*m_parameter)*c);
         if(k.signum() < 0 || k.bits() > 256 || k >= m_p) {
            throw Invalid_Argument("OZMST algorithm 1 nonce hash outside range");
         }
         if(k.is_zero()) { c+=2; continue; }
         derive=false;
      }
      try { return candidate(digest,x,u,k,control); }
      catch(const Retry_Nonce&) { k=(k+1) % m_p; }
   }
   throw Invalid_State("OZMST algorithm 1 signing attempt bound exhausted");
}
bool OZMST286_Alg1::verify(const BigInt& digest, std::span<const BigInt> public_key,
                          std::span<const BigInt> signature, std::optional<BigInt> control) const {
   if(!valid_digest(digest) || public_key.size()!=2 || signature.size()!=(control ? 3 : 2) ||
      (control && !positive_below(*control,m_q))) { return false; }
   const auto& r=signature[0]; const auto& s=signature[1];
   if(!positive_below(r,m_p) || !positive_below(s,m_q) || (r % m_q).is_zero() ||
      !member(public_key[0],m_parameter) || !member(public_key[1],m_parameter)) { return false; }
   const auto rp=r % m_q;
   const auto z1=multiply(power(public_key[1],s,m_parameter),power(public_key[0],rp,m_parameter),m_parameter);
   if(multiply(z1,r,m_parameter)!=digest) { return false; }
   if(!control) { return true; }
   const auto parameter=m_parameter*(*control);
   if(!member(signature[2],parameter)) { return false; }
   const auto inv=inverse(*control,m_p);
   const auto g3=(z1*inv) % m_p;
   const auto s1=(s*(*control)) % m_q;
   const auto r1=(*control+rp*(1+parameter)) % m_q;
   const auto z2=(public_key[1]*inv) % m_p;
   const auto g4=multiply(power(z2,s1,parameter),power(signature[2],r1,parameter),parameter);
   return g3==g4;
}
}  // namespace Botan
