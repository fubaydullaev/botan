/* O‘zMSt 286 algorithm 2 explicit-domain signatures.
* Botan is released under the Simplified BSD License (see license.txt)
*/
#include <botan/internal/ozmst286_alg2.h>
#include <botan/ec_scalar.h>
#include <botan/ec_apoint.h>
#include <botan/exceptn.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/ozmst285.h>
namespace Botan {
namespace {
EC_Scalar private_scalar(const EC_Group& group, std::span<const uint8_t> bytes) {
   auto scalar = EC_Scalar::deserialize(group,bytes);
   if(!scalar || scalar->is_zero()) { throw Invalid_Argument("Invalid OZMST private scalar"); }
   return std::move(*scalar);
}
// Uniform rejection sampling; bound the inner sampler as well as r/s retries.
// Domain validation restricts the scalar encoding to 32 bytes / 255..256 bits.
EC_Scalar random_scalar(const EC_Group& group, RandomNumberGenerator& rng, size_t& remaining) {
   secure_vector<uint8_t> bytes(group.get_order_bytes());
   const auto excess = 8 * bytes.size() - group.get_order_bits();
   while(remaining > 0) {
      --remaining;
      rng.randomize(bytes);
      bytes.front() &= static_cast<uint8_t>(0xFF >> excess);
      auto value = EC_Scalar::deserialize(group,bytes);
      if(value && value->is_nonzero()) { return std::move(*value); }
   }
   throw Internal_Error("OZMST random scalar retries exhausted");
}
EC_Scalar digest_scalar(const EC_Group& group, std::span<const uint8_t> digest) {
   if(digest.size() != 32) { throw Invalid_Argument("OZMST algorithm 2 requires a 32-byte digest"); }
   const std::vector<uint8_t> reversed(digest.rbegin(),digest.rend());
   auto value = EC_Scalar::from_bytes_mod_order(group,reversed);
   return value.is_zero() ? EC_Scalar::one(group) : std::move(value);
}
}  // namespace
OZMST286_Alg2::OZMST286_Alg2(const EC_Group& group, RandomNumberGenerator& validation_rng) : m_group(group) {
   // Supplied 1092:2009 section 5.2.3. These Ozmst-specific checks also
   // apply to builtin groups, which generic verify_group trusts immediately.
   if(group.get_p_bits() != 256 || group.get_order_bits() < 255 || group.get_order_bits() > 256 ||
      group.get_a().is_zero() || group.get_b().is_zero() ||
      group.get_cofactor() < 1 || group.get_cofactor() > 4 || !group.verify_group(validation_rng,true)) {
      throw Invalid_Argument("Unsupported or invalid OZMST explicit domain");
   }
   const BigInt cardinality = group.get_order() * group.get_cofactor();
   const BigInt distance = cardinality - (group.get_p() + 1);
   // q > 4 sqrt(p) under the declared bounds. The Hasse interval contains
   // at most one multiple of q, establishing the claimed h*q cardinality.
   if(cardinality == group.get_p() || distance * distance > group.get_p() * 4) {
      throw Invalid_Argument("Invalid OZMST group cardinality");
   }
   BigInt power = BigInt::one();
   for(size_t i = 1; i <= 31; ++i) {
      power = (power * group.get_p()) % group.get_order();
      if(power == 1) { throw Invalid_Argument("Invalid OZMST embedding degree"); }
   }
}
std::vector<uint8_t> OZMST286_Alg2::public_key(std::span<const uint8_t> private_key, RandomNumberGenerator& rng) const {
   const auto x = private_scalar(m_group,private_key);
   return EC_AffinePoint::g_mul(x,rng).serialize_uncompressed<std::vector<uint8_t>>();
}
std::vector<uint8_t> OZMST286_Alg2::sign_digest(std::span<const uint8_t> private_key, std::span<const uint8_t> digest,
                                             RandomNumberGenerator& rng) const {
   const auto x = private_scalar(m_group,private_key);
   const auto e = digest_scalar(m_group,digest);
   const auto scope = CT::scoped_poison(x);
   size_t remaining = 128;
   for(size_t attempt = 0; attempt < 128; ++attempt) {
      const auto k = random_scalar(m_group,rng,remaining);
      CT::poison(k);
      const auto r = EC_Scalar::gk_x_mod_order(k,rng);
      const auto s = r * x + k * e;
      CT::unpoison_all(r,s);
      if(r.is_nonzero() && s.is_nonzero()) { return EC_Scalar::serialize_pair(r,s); }
   }
   throw Internal_Error("OZMST signature retries exhausted");
}
secure_vector<uint8_t> OZMST286_Alg2::generate_private_scalar(RandomNumberGenerator& rng) const {
   size_t remaining = 128;
   return random_scalar(m_group,rng,remaining).serialize<secure_vector<uint8_t>>();
}
bool OZMST286_Alg2::valid_public_key(std::span<const uint8_t> public_key) const {
   if(public_key.size() != 65 || public_key[0] != 0x04) { return false; }
   const auto point = EC_AffinePoint::deserialize_uncompressed(m_group,public_key);
   if(!point || point->is_identity()) { return false; }
   // The point and q are public. With an unseeded RNG multiplication does not
   // add random multiples of q: [(q-1)]Q == -Q is exactly the test [q]Q == 0,
   // including for points outside the prime-order subgroup on cofactor curves.
   Null_RNG public_rng;
   const auto q_minus_one = EC_Scalar::one(m_group).negate();
   return point->mul(q_minus_one, public_rng) == point->negate();
}
bool OZMST286_Alg2::verify_digest(std::span<const uint8_t> public_key, std::span<const uint8_t> digest,
                                 std::span<const uint8_t> signature) const {
   if(digest.size() != 32 || signature.size() != 64 || !valid_public_key(public_key)) { return false; }
   auto point = EC_AffinePoint::deserialize_uncompressed(m_group,public_key);
   auto rs = EC_Scalar::deserialize_pair(m_group,signature);
   if(!point || point->is_identity() || !rs || rs->first.is_zero() || rs->second.is_zero()) { return false; }
   const auto e = digest_scalar(m_group,digest);
   const auto v = e.invert_vartime();
   const EC_Group::Mul2Table table(*point);
   return table.mul2_vartime_x_mod_order_eq(rs->first,v,rs->second,rs->first.negate());
}
std::vector<uint8_t> OZMST286_Alg2::sign_message(std::span<const uint8_t> private_key, std::span<const uint8_t> message,
                                              std::span<const uint8_t> sbox, RandomNumberGenerator& rng) const {
   OZMST285_Alg2_Explicit hash(sbox);
   hash.update(message);
   return sign_digest(private_key,hash.final(),rng);
}
bool OZMST286_Alg2::verify_message(std::span<const uint8_t> public_key, std::span<const uint8_t> message,
                                  std::span<const uint8_t> sbox, std::span<const uint8_t> signature) const {
   OZMST285_Alg2_Explicit hash(sbox);
   hash.update(message);
   return verify_digest(public_key,hash.final(),signature);
}
}  // namespace Botan
