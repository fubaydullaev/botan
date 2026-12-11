/* Botan is released under the Simplified BSD License (see license.txt) */
#ifndef BOTAN_OZMST286_ALG1_H_
#define BOTAN_OZMST286_ALG1_H_
#include <botan/bigint.h>
#include <botan/exceptn.h>
#include <botan/pk_keys.h>
#include <array>
#include <functional>
#include <optional>
#include <span>
#include <vector>
namespace Botan {
/** Internal integer-only prototype from the supplied O'z DSt 1092:2009 text.
* Explicit domain, no serialization/profile/default. Variable-time arithmetic.
* Structural checks do not certify prime domains, strength or production OIDs.
*/
class OZMST286_Alg1 final {
   public:
      using IntegerHash = std::function<BigInt(const BigInt&)>;
      class Retry_Nonce final : public Invalid_Argument {
         public:
            Retry_Nonce() : Invalid_Argument("OZMST algorithm 1 nonce requires retry") {}
      };
      OZMST286_Alg1(BigInt p, BigInt q, BigInt parameter, BigInt generator);
      std::array<BigInt,2> public_key(const BigInt& x, const BigInt& u) const;
      /** Returns r,s or r,s,y1; u=1 requires a public generator. */
      std::vector<BigInt> sign_with_nonce(const BigInt& digest, const BigInt& x, const BigInt& u,
                                         const BigInt& nonce, std::optional<BigInt> control = std::nullopt) const;
      /** Hash callback consumes the exact unreduced integer m+(1+mR)c and
      * returns a nonnegative <=256-bit integer. Caller defines its byte/hash
      * profile. max_attempts bounds both hash-zero and equation retries.
      */
      std::vector<BigInt> sign_digest(const BigInt& digest, const BigInt& x, const BigInt& u,
                                     const IntegerHash& hash, std::optional<BigInt> control = std::nullopt,
                                     size_t max_attempts = 128) const;
      bool verify(const BigInt& digest, std::span<const BigInt> public_key,
                  std::span<const BigInt> signature, std::optional<BigInt> control = std::nullopt) const;
      bool check_public_key(std::span<const BigInt> public_key) const;
   private:
      BigInt multiply(const BigInt& a, const BigInt& b, const BigInt& parameter) const;
      BigInt power(const BigInt& a, const BigInt& exponent, const BigInt& parameter) const;
      bool member(const BigInt& a, const BigInt& parameter) const;
      bool valid_digest(const BigInt& digest) const;
      void check_private(const BigInt& x, const BigInt& u) const;
      void check_inputs(const BigInt& digest, const BigInt& x, const BigInt& u,
                        const std::optional<BigInt>& control) const;
      std::vector<BigInt> candidate(const BigInt& digest, const BigInt& x, const BigInt& u,
                                   const BigInt& nonce, const std::optional<BigInt>& control) const;
      BigInt m_p, m_q, m_parameter, m_generator;
};
/** Mandatory selection of the same local prototype nonce transport as EVP. */
enum class OZMST286_Alg1_Nonce_Encoding { BE_Minimal };
/** Domain order is p,q,R,g; public values are y,z, private values are x,u.
* Raw public bytes are y[P]||z[P], private bytes x[Q]||u[Q], big endian.
* No production ASN.1/OID profile or public-domain disclosure is implied.
*/
class OZMST286_Alg1_PublicKey : public virtual Public_Key {
   public:
      OZMST286_Alg1_PublicKey(const std::array<BigInt,4>& domain, const std::array<BigInt,2>& public_values,
                             std::span<const uint8_t> sbox, std::optional<BigInt> control,
                             OZMST286_Alg1_Nonce_Encoding encoding, RandomNumberGenerator& rng);
      std::string algo_name() const override { return "OZMST286-ALG1-EXPLICIT-BE"; }
      size_t estimated_strength() const override { return 0; }
      size_t key_length() const override { return m_domain[0].bits(); }
      bool supports_operation(PublicKeyOperation op) const override { return op==PublicKeyOperation::Signature; }
      bool check_key(RandomNumberGenerator& rng, bool strong) const override;
      std::unique_ptr<Private_Key> generate_another(RandomNumberGenerator& rng) const override;
      AlgorithmIdentifier algorithm_identifier() const override;
      std::vector<uint8_t> public_key_bits() const override;
      std::vector<uint8_t> raw_public_key_bits() const override;
      std::unique_ptr<PK_Ops::Verification> _create_verification_op(const PK_Signature_Options_Reader& options) const override;
   protected:
      std::array<BigInt,4> m_domain;
      OZMST286_Alg1 m_algorithm;
      std::array<BigInt,2> m_public;
      std::vector<uint8_t> m_sbox;
      std::optional<BigInt> m_control;
      OZMST286_Alg1_Nonce_Encoding m_encoding;
};
class OZMST286_Alg1_PrivateKey final : public OZMST286_Alg1_PublicKey, public Private_Key {
   public:
      OZMST286_Alg1_PrivateKey(const std::array<BigInt,4>& domain, const std::array<BigInt,2>& private_values,
                              std::span<const uint8_t> sbox, std::optional<BigInt> control,
                              OZMST286_Alg1_Nonce_Encoding encoding, RandomNumberGenerator& rng);
      OZMST286_Alg1_PrivateKey(RandomNumberGenerator& rng, const std::array<BigInt,4>& domain,
                              std::span<const uint8_t> sbox, std::optional<BigInt> control,
                              OZMST286_Alg1_Nonce_Encoding encoding, bool public_generator);
      bool check_key(RandomNumberGenerator& rng, bool strong) const override;
      std::unique_ptr<Public_Key> public_key() const override;
      secure_vector<uint8_t> raw_private_key_bits() const override;
      secure_vector<uint8_t> private_key_bits() const override;
      std::unique_ptr<PK_Ops::Signature> _create_signature_op(RandomNumberGenerator& rng,
                                                const PK_Signature_Options_Reader& options) const override;
   private:
      std::array<BigInt,2> m_private;
};
}  // namespace Botan
#endif
