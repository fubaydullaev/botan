/* Botan is released under the Simplified BSD License (see license.txt) */
#include <botan/internal/ozmst286_alg1.h>
#include <botan/internal/ozmst285.h>
#include <botan/internal/pk_options_impl.h>
#include <botan/numthry.h>
#include <botan/pk_ops.h>
#include <algorithm>
#include <utility>
namespace Botan {
namespace {
using Domain = std::array<BigInt,4>;
using Values = std::array<BigInt,2>;
constexpr std::string_view HASH_NAME="OZMST285-ALG2-EXPLICIT";
void bounds(const Domain& d) {
   if(d[0].signum()<=0 || d[0].bits()<256 || d[0].bits()>4096 ||
      d[1].signum()<=0 || d[1].bits()<255 || d[1].bits()>256) {
      throw Invalid_Argument("Unsupported OZMST algorithm 1 domain size");
   }
}
Domain validated(const Domain& d,RandomNumberGenerator& rng) {
   bounds(d);
   if(!is_prime(d[0],rng,128) || !is_prime(d[1],rng,128)) {
      throw Invalid_Argument("OZMST algorithm 1 native keys require prime p/q");
   }
   return d;
}
OZMST286_Alg1 algorithm(const Domain& d) {
   bounds(d);
   return OZMST286_Alg1(d[0],d[1],d[2],d[3]);
}
Values derive_public(const Domain& d,const Values& secret) {
   return algorithm(d).public_key(secret[0],secret[1]);
}
Values generate_private(const Domain& d,RandomNumberGenerator& rng,bool public_generator) {
   const auto checked=validated(d,rng);
   (void)algorithm(checked);
   return {BigInt::random_integer(rng,BigInt(2),checked[1]),
           public_generator?BigInt(1):BigInt::random_integer(rng,BigInt(2),checked[1])};
}
bool read_options(const PK_Signature_Options_Reader& options) {
   require_software_provider(options,"OZMST286-ALG1-EXPLICIT-BE");
   acknowledge_always_deterministic(options);
   const bool raw=options.using_externally_computed_prehash();
   const auto hash=raw?externally_computed_prehash_name(options):options.hash_function();
   if(hash && *hash!=HASH_NAME) { throw Invalid_Argument("OZMST algorithm 1 requires its explicit-table digest"); }
   return raw;
}
class Input final {
   public:
      Input(std::span<const uint8_t> sbox,bool raw) : m_hash(sbox),m_raw(raw) {}
      void update(std::span<const uint8_t> data) {
         if(!m_raw) { m_hash.update(data);return; }
         if(data.size()>m_digest.size()-m_used) {
            m_used=0;m_digest.fill(0);throw Invalid_Argument("OZMST external digest must be exactly 32 bytes");
         }
         std::copy(data.begin(),data.end(),m_digest.begin()+m_used);m_used+=data.size();
      }
      BigInt finish() {
         if(!m_raw) { return BigInt(m_hash.final_stdvec()); }
         const auto used=std::exchange(m_used,0);
         if(used!=m_digest.size()) { m_digest.fill(0);throw Invalid_Argument("OZMST external digest must be exactly 32 bytes"); }
         return BigInt(m_digest);
      }
      std::string name() const { return m_raw?"Raw":std::string(HASH_NAME); }
   private:
      OZMST285_Alg2_Explicit m_hash;
      const bool m_raw;
      std::array<uint8_t,32> m_digest{};
      size_t m_used=0;
};
size_t sig_size(const Domain& d,const std::optional<BigInt>& control) {
   return d[0].bytes()*(control?2:1)+d[1].bytes();
}
std::vector<uint8_t> encode(std::span<const BigInt> values,size_t pbytes,size_t qbytes) {
   std::vector<uint8_t> out(pbytes+qbytes+(values.size()==3?pbytes:0));
   values[0].serialize_to(std::span(out).first(pbytes));
   values[1].serialize_to(std::span(out).subspan(pbytes,qbytes));
   if(values.size()==3) { values[2].serialize_to(std::span(out).last(pbytes)); }
   return out;
}
class Sign final : public PK_Ops::Signature {
   public:
      Sign(const Domain& domain,const Values& secret,std::span<const uint8_t> sbox,
           const std::optional<BigInt>& control,const PK_Signature_Options_Reader& options) :
         m_domain(domain),m_algorithm(algorithm(domain)),m_secret(secret),m_sbox(sbox.begin(),sbox.end()),
         m_control(control),m_input(sbox,read_options(options)) {}
      void update(std::span<const uint8_t> input) override { m_input.update(input); }
      std::vector<uint8_t> sign(RandomNumberGenerator&) override {
         const auto digest=m_input.finish();
         const auto signature=m_algorithm.sign_digest(digest,m_secret[0],m_secret[1],[&](const BigInt& integer) {
            auto bytes=integer.serialize<secure_vector<uint8_t>>(std::max<size_t>(1,integer.bytes()));
            OZMST285_Alg2_Explicit hash(m_sbox);hash.update(bytes);
            const auto output=hash.final<secure_vector<uint8_t>>();
            return BigInt(output);
         },m_control,128);
         return encode(signature,m_domain[0].bytes(),m_domain[1].bytes());
      }
      size_t signature_length() const override { return sig_size(m_domain,m_control); }
      std::string hash_function() const override { return m_input.name(); }
   private:
      Domain m_domain;
      OZMST286_Alg1 m_algorithm;
      Values m_secret;
      std::vector<uint8_t> m_sbox;
      std::optional<BigInt> m_control;
      Input m_input;
};
class Verify final : public PK_Ops::Verification {
   public:
      Verify(const Domain& domain,const Values& pub,std::span<const uint8_t> sbox,
             const std::optional<BigInt>& control,const PK_Signature_Options_Reader& options) :
         m_domain(domain),m_algorithm(algorithm(domain)),m_public(pub),m_control(control),m_input(sbox,read_options(options)) {}
      void update(std::span<const uint8_t> input) override { m_input.update(input); }
      bool is_valid_signature(std::span<const uint8_t> sig) override {
         try {
            const auto digest=m_input.finish();
            if(sig.size()!=sig_size(m_domain,m_control)) { return false; }
            const auto pbytes=m_domain[0].bytes(),qbytes=m_domain[1].bytes();
            std::vector<BigInt> values={BigInt(sig.first(pbytes)),BigInt(sig.subspan(pbytes,qbytes))};
            if(m_control) { values.emplace_back(sig.last(pbytes)); }
            return m_algorithm.verify(digest,m_public,values,m_control);
         } catch(const Invalid_Argument&) { return false; }
      }
      std::string hash_function() const override { return m_input.name(); }
   private:
      Domain m_domain;
      OZMST286_Alg1 m_algorithm;
      Values m_public;
      std::optional<BigInt> m_control;
      Input m_input;
};
}  // namespace
OZMST286_Alg1_PublicKey::OZMST286_Alg1_PublicKey(const Domain& domain,const Values& pub,
   std::span<const uint8_t> sbox,std::optional<BigInt> control,OZMST286_Alg1_Nonce_Encoding encoding,
   RandomNumberGenerator& rng) : m_domain(validated(domain,rng)),m_algorithm(algorithm(m_domain)),
   m_public(pub),m_sbox(sbox.begin(),sbox.end()),m_control(std::move(control)),m_encoding(encoding) {
   const OZMST285_Alg2_Explicit check_table(sbox);
   if(encoding!=OZMST286_Alg1_Nonce_Encoding::BE_Minimal || !m_algorithm.check_public_key(m_public) ||
      (m_control && (m_control->signum()<=0 || *m_control>=m_domain[1]))) {
      throw Invalid_Argument("Invalid OZMST algorithm 1 native key/profile");
   }
}
bool OZMST286_Alg1_PublicKey::check_key(RandomNumberGenerator& rng,bool strong) const {
   return is_prime(m_domain[0],rng,strong?128:64) && is_prime(m_domain[1],rng,strong?128:64)
      && m_algorithm.check_public_key(m_public);
}
std::unique_ptr<Private_Key> OZMST286_Alg1_PublicKey::generate_another(RandomNumberGenerator& rng) const {
   return std::make_unique<OZMST286_Alg1_PrivateKey>(rng,m_domain,m_sbox,m_control,m_encoding,m_public[1]==m_domain[3]);
}
AlgorithmIdentifier OZMST286_Alg1_PublicKey::algorithm_identifier() const {
   throw Not_Implemented("OZMST production ASN.1 profile is unavailable");
}
std::vector<uint8_t> OZMST286_Alg1_PublicKey::public_key_bits() const {
   throw Not_Implemented("OZMST production public-key encoding is unavailable; use explicit raw values");
}
std::vector<uint8_t> OZMST286_Alg1_PublicKey::raw_public_key_bits() const {
   auto out=m_public[0].serialize<std::vector<uint8_t>>(m_domain[0].bytes());
   const auto z=m_public[1].serialize<std::vector<uint8_t>>(m_domain[0].bytes());
   out.insert(out.end(),z.begin(),z.end());return out;
}
std::unique_ptr<PK_Ops::Verification> OZMST286_Alg1_PublicKey::_create_verification_op(
   const PK_Signature_Options_Reader& options) const {
   return std::make_unique<Verify>(m_domain,m_public,m_sbox,m_control,options);
}
OZMST286_Alg1_PrivateKey::OZMST286_Alg1_PrivateKey(const Domain& domain,const Values& secret,
   std::span<const uint8_t> sbox,std::optional<BigInt> control,OZMST286_Alg1_Nonce_Encoding encoding,
   RandomNumberGenerator& rng) : OZMST286_Alg1_PublicKey(domain,derive_public(domain,secret),sbox,std::move(control),encoding,rng),
   m_private(secret) {}
OZMST286_Alg1_PrivateKey::OZMST286_Alg1_PrivateKey(RandomNumberGenerator& rng,const Domain& domain,
   std::span<const uint8_t> sbox,std::optional<BigInt> control,OZMST286_Alg1_Nonce_Encoding encoding,bool public_generator) :
   OZMST286_Alg1_PrivateKey(domain,generate_private(domain,rng,public_generator),sbox,std::move(control),encoding,rng) {}
bool OZMST286_Alg1_PrivateKey::check_key(RandomNumberGenerator& rng,bool strong) const {
   return OZMST286_Alg1_PublicKey::check_key(rng,strong) && m_algorithm.public_key(m_private[0],m_private[1])==m_public;
}
std::unique_ptr<Public_Key> OZMST286_Alg1_PrivateKey::public_key() const {
   return std::make_unique<OZMST286_Alg1_PublicKey>(static_cast<const OZMST286_Alg1_PublicKey&>(*this));
}
secure_vector<uint8_t> OZMST286_Alg1_PrivateKey::raw_private_key_bits() const {
   auto out=m_private[0].serialize<secure_vector<uint8_t>>(m_domain[1].bytes());
   const auto u=m_private[1].serialize<secure_vector<uint8_t>>(m_domain[1].bytes());
   out.insert(out.end(),u.begin(),u.end());return out;
}
secure_vector<uint8_t> OZMST286_Alg1_PrivateKey::private_key_bits() const {
   throw Not_Implemented("OZMST production private-key encoding is unavailable; use explicit raw values");
}
std::unique_ptr<PK_Ops::Signature> OZMST286_Alg1_PrivateKey::_create_signature_op(
   RandomNumberGenerator&,const PK_Signature_Options_Reader& options) const {
   return std::make_unique<Sign>(m_domain,m_private,m_sbox,m_control,options);
}
}  // namespace Botan
