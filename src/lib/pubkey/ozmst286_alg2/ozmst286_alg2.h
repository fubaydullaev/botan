/* Botan is released under the Simplified BSD License (see license.txt) */
#ifndef BOTAN_OZMST286_ALG2_H_
#define BOTAN_OZMST286_ALG2_H_
#include <botan/ec_group.h>
#include <botan/rng.h>
#include <botan/pk_keys.h>
#include <vector>
namespace Botan {
/** Internal explicit-domain API with 256-bit fields and validated subgroup points.
* Digest input is 32 little-endian bytes; private scalar is 32 big-endian bytes.
* Signature is r||s, each 32-byte big-endian; public points use uncompressed SEC1.
* These transport conventions are explicit prototypes, not production PKI mappings.
*/
class OZMST286_Alg2 final {
   public:
      OZMST286_Alg2(const EC_Group& group, RandomNumberGenerator& validation_rng);
      std::vector<uint8_t> public_key(std::span<const uint8_t> private_key, RandomNumberGenerator& rng) const;
      std::vector<uint8_t> sign_digest(std::span<const uint8_t> private_key, std::span<const uint8_t> digest,
                                       RandomNumberGenerator& rng) const;
      // Raw scalar, not a serialized PKI key. At most 128 candidate draws.
      secure_vector<uint8_t> generate_private_scalar(RandomNumberGenerator& rng) const;
      bool valid_public_key(std::span<const uint8_t> public_key) const;
      bool verify_digest(std::span<const uint8_t> public_key, std::span<const uint8_t> digest,
                         std::span<const uint8_t> signature) const;
      std::vector<uint8_t> sign_message(std::span<const uint8_t> private_key, std::span<const uint8_t> message,
                                        std::span<const uint8_t> sbox, RandomNumberGenerator& rng) const;
      bool verify_message(std::span<const uint8_t> public_key, std::span<const uint8_t> message,
                          std::span<const uint8_t> sbox, std::span<const uint8_t> signature) const;
   private:
      EC_Group m_group;
};
/** Internal prototype keys with an owned explicit S-box. No ASN.1 profile is implied. */
class OZMST286_Alg2_PublicKey : public virtual Public_Key {
   public:
      OZMST286_Alg2_PublicKey(const EC_Group& group, std::span<const uint8_t> public_point,
                             std::span<const uint8_t> sbox, RandomNumberGenerator& validation_rng);
      std::string algo_name() const override { return "OZMST286-ALG2-EXPLICIT"; }
      size_t estimated_strength() const override { return 0; } // No claim for arbitrary explicit parameters.
      size_t key_length() const override { return m_group.get_order_bits(); }
      bool supports_operation(PublicKeyOperation op) const override { return op == PublicKeyOperation::Signature; }
      bool check_key(RandomNumberGenerator& rng, bool strong) const override;
      std::unique_ptr<Private_Key> generate_another(RandomNumberGenerator& rng) const override;
      AlgorithmIdentifier algorithm_identifier() const override;
      std::vector<uint8_t> public_key_bits() const override;
      std::vector<uint8_t> raw_public_key_bits() const override { return m_public_point; }
      std::unique_ptr<PK_Ops::Verification> _create_verification_op(const PK_Signature_Options_Reader& options) const override;
   protected:
      EC_Group m_group;
      OZMST286_Alg2 m_algorithm;
      std::vector<uint8_t> m_public_point;
      std::vector<uint8_t> m_sbox;
};
class OZMST286_Alg2_PrivateKey final : public OZMST286_Alg2_PublicKey, public Private_Key {
   public:
      OZMST286_Alg2_PrivateKey(const EC_Group& group, std::span<const uint8_t> scalar,
                              std::span<const uint8_t> sbox, RandomNumberGenerator& rng);
      OZMST286_Alg2_PrivateKey(RandomNumberGenerator& rng, const EC_Group& group, std::span<const uint8_t> sbox);
      bool check_key(RandomNumberGenerator& rng, bool strong) const override;
      std::unique_ptr<Public_Key> public_key() const override;
      secure_vector<uint8_t> raw_private_key_bits() const override { return m_private_scalar; }
      secure_vector<uint8_t> private_key_bits() const override;
      std::unique_ptr<PK_Ops::Signature> _create_signature_op(RandomNumberGenerator& rng,
                                               const PK_Signature_Options_Reader& options) const override;
   private:
      secure_vector<uint8_t> m_private_scalar;
};
}  // namespace Botan
#endif
