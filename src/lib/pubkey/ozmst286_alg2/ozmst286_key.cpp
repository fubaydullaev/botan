/* Native Botan operations for the explicit-domain O‘zMSt prototype.
* Botan is released under the Simplified BSD License (see license.txt)
*/
#include <botan/internal/ozmst286_alg2.h>
#include <botan/ec_apoint.h>
#include <botan/ec_scalar.h>
#include <botan/exceptn.h>
#include <botan/pk_ops.h>
#include <botan/internal/ozmst285.h>
#include <botan/internal/pk_options_impl.h>
#include <algorithm>
#include <array>
#include <utility>
namespace Botan {
namespace {
constexpr std::string_view HASH_NAME = "OZMST285-ALG2-EXPLICIT";
bool read_options(const PK_Signature_Options_Reader& options) {
   require_software_provider(options,"OZMST286-ALG2-EXPLICIT");
   if(options.using_deterministic_signature()) {
      throw Invalid_Argument("OZMST algorithm 2 requires randomized signatures");
   }
   const bool raw = options.using_externally_computed_prehash();
   const auto hash = raw ? externally_computed_prehash_name(options) : options.hash_function();
   if(hash && *hash != HASH_NAME) { throw Invalid_Argument("OZMST key requires its explicit-table digest"); }
   // Botan rejects remaining unexamined options rather than silently ignoring them.
   return raw;
}
class Input_State final {
   public:
      Input_State(std::span<const uint8_t> sbox, bool raw) : m_hash(sbox), m_raw(raw) {}
      void update(std::span<const uint8_t> input) {
         if(!m_raw) { m_hash.update(input); return; }
         if(input.size() > m_digest.size() - m_used) {
            m_used = 0;
            throw Invalid_Argument("OZMST external digest must be exactly 32 bytes");
         }
         std::copy(input.begin(),input.end(),m_digest.begin()+m_used);
         m_used += input.size();
      }
      std::vector<uint8_t> finish() {
         if(!m_raw) { return m_hash.final_stdvec(); }
         const auto used = std::exchange(m_used,0);
         if(used != m_digest.size()) { throw Invalid_Argument("OZMST external digest must be exactly 32 bytes"); }
         return {m_digest.begin(),m_digest.end()};
      }
      std::string hash_name() const { return m_raw ? "Raw" : std::string(HASH_NAME); }
   private:
      OZMST285_Alg2_Explicit m_hash;
      const bool m_raw;
      std::array<uint8_t,32> m_digest{};
      size_t m_used = 0;
};
class Signature_Op final : public PK_Ops::Signature {
   public:
      Signature_Op(OZMST286_Alg2 algorithm, std::span<const uint8_t> scalar, std::span<const uint8_t> sbox,
                   const PK_Signature_Options_Reader& options) :
         m_algorithm(std::move(algorithm)), m_scalar(scalar.begin(),scalar.end()), m_input(sbox,read_options(options)) {}
      void update(std::span<const uint8_t> input) override { m_input.update(input); }
      std::vector<uint8_t> sign(RandomNumberGenerator& rng) override {
         const auto digest = m_input.finish();
         return m_algorithm.sign_digest(m_scalar,digest,rng);
      }
      size_t signature_length() const override { return 64; }
      std::string hash_function() const override { return m_input.hash_name(); }
   private:
      OZMST286_Alg2 m_algorithm;
      secure_vector<uint8_t> m_scalar;
      Input_State m_input;
};
class Verification_Op final : public PK_Ops::Verification {
   public:
      Verification_Op(OZMST286_Alg2 algorithm, std::span<const uint8_t> point, std::span<const uint8_t> sbox,
                      const PK_Signature_Options_Reader& options) :
         m_algorithm(std::move(algorithm)), m_point(point.begin(),point.end()), m_input(sbox,read_options(options)) {}
      void update(std::span<const uint8_t> input) override { m_input.update(input); }
      bool is_valid_signature(std::span<const uint8_t> sig) override {
         try { return m_algorithm.verify_digest(m_point,m_input.finish(),sig); }
         catch(const Invalid_Argument&) { return false; }
      }
      std::string hash_function() const override { return m_input.hash_name(); }
   private:
      OZMST286_Alg2 m_algorithm;
      std::vector<uint8_t> m_point;
      Input_State m_input;
};
secure_vector<uint8_t> new_scalar(const EC_Group& group, RandomNumberGenerator& rng) {
   const OZMST286_Alg2 validated(group,rng);
   return validated.generate_private_scalar(rng);
}
}  // namespace
OZMST286_Alg2_PublicKey::OZMST286_Alg2_PublicKey(const EC_Group& group, std::span<const uint8_t> public_point,
                                               std::span<const uint8_t> sbox, RandomNumberGenerator& validation_rng) :
   m_group(group), m_algorithm(group,validation_rng), m_public_point(public_point.begin(),public_point.end()),
   m_sbox(sbox.begin(),sbox.end()) {
   const OZMST285_Alg2_Explicit validate_table(sbox);
   if(!m_algorithm.valid_public_key(public_point)) { throw Invalid_Argument("Invalid OZMST public subgroup point"); }
}
bool OZMST286_Alg2_PublicKey::check_key(RandomNumberGenerator& rng, bool strong) const {
   return m_algorithm.valid_public_key(m_public_point) && m_group.verify_group(rng,strong);
}
std::unique_ptr<Private_Key> OZMST286_Alg2_PublicKey::generate_another(RandomNumberGenerator& rng) const {
   return std::make_unique<OZMST286_Alg2_PrivateKey>(rng,m_group,m_sbox);
}
AlgorithmIdentifier OZMST286_Alg2_PublicKey::algorithm_identifier() const {
   throw Not_Implemented("OZMST production ASN.1 profile is unavailable");
}
std::vector<uint8_t> OZMST286_Alg2_PublicKey::public_key_bits() const {
   throw Not_Implemented("OZMST production public-key encoding is unavailable; use raw_public_key_bits");
}
std::unique_ptr<PK_Ops::Verification> OZMST286_Alg2_PublicKey::_create_verification_op(
   const PK_Signature_Options_Reader& options) const {
   return std::make_unique<Verification_Op>(m_algorithm,m_public_point,m_sbox,options);
}
OZMST286_Alg2_PrivateKey::OZMST286_Alg2_PrivateKey(const EC_Group& group, std::span<const uint8_t> scalar,
                                                std::span<const uint8_t> sbox, RandomNumberGenerator& rng) :
   OZMST286_Alg2_PublicKey(group,OZMST286_Alg2(group,rng).public_key(scalar,rng),sbox,rng),
   m_private_scalar(scalar.begin(),scalar.end()) {}
OZMST286_Alg2_PrivateKey::OZMST286_Alg2_PrivateKey(RandomNumberGenerator& rng, const EC_Group& group,
                                                std::span<const uint8_t> sbox) :
   OZMST286_Alg2_PrivateKey(group,new_scalar(group,rng),sbox,rng) {}
bool OZMST286_Alg2_PrivateKey::check_key(RandomNumberGenerator& rng, bool strong) const {
   return OZMST286_Alg2_PublicKey::check_key(rng,strong) && m_algorithm.public_key(m_private_scalar,rng)==m_public_point;
}
std::unique_ptr<Public_Key> OZMST286_Alg2_PrivateKey::public_key() const {
   return std::make_unique<OZMST286_Alg2_PublicKey>(static_cast<const OZMST286_Alg2_PublicKey&>(*this));
}
secure_vector<uint8_t> OZMST286_Alg2_PrivateKey::private_key_bits() const {
   throw Not_Implemented("OZMST production private-key encoding is unavailable; use raw_private_key_bits");
}
std::unique_ptr<PK_Ops::Signature> OZMST286_Alg2_PrivateKey::_create_signature_op(
   RandomNumberGenerator&, const PK_Signature_Options_Reader& options) const {
   return std::make_unique<Signature_Op>(m_algorithm,m_private_scalar,m_sbox,options);
}
}  // namespace Botan
