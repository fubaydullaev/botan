/*
* O‘zMSt 270 algorithm 3 explicit-parameter prototype
* Botan is released under the Simplified BSD License (see license.txt)
*/
#ifndef BOTAN_OZMST270_ALG3_H_
#define BOTAN_OZMST270_ALG3_H_
#include <botan/block_cipher.h>
#include <botan/internal/gost_28147.h>
#if defined(BOTAN_HAS_MODE_CFB)
#include <botan/internal/cfb.h>
#include <botan/exceptn.h>
#endif

namespace Botan {
/** Explicit K1..K8 rows; no production OID or default table is implied. */
class OZMST270_Alg3 final : public Block_Cipher_Fixed_Params<8, 32> {
   public:
      explicit OZMST270_Alg3(std::span<const uint8_t> sbox) : m_cipher(sbox), m_sbox(sbox.begin(), sbox.end()) {}
      std::string name() const override { return "OZMST270-ALG3-EXPLICIT"; }
      void encrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const override {
         m_cipher.encrypt_n(in, out, blocks);
      }
      void decrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const override {
         m_cipher.decrypt_n(in, out, blocks);
      }
      void clear() override { m_cipher.clear(); }
      bool has_keying_material() const override { return m_cipher.has_keying_material(); }
      std::unique_ptr<BlockCipher> new_object() const override {
         return std::make_unique<OZMST270_Alg3>(m_sbox);
      }
   private:
      void key_schedule(std::span<const uint8_t> key) override { m_cipher.set_key(key); }
      GOST_28147_89 m_cipher;
      std::vector<uint8_t> m_sbox;
};
#if defined(BOTAN_HAS_MODE_CFB)
/** Native CFB64 adapter with the explicit 8-byte IV required by this profile. */
class OZMST270_Alg3_CFB64 final : public Cipher_Mode {
   public:
      OZMST270_Alg3_CFB64(std::span<const uint8_t> sbox, Cipher_Dir direction) {
         if(direction == Cipher_Dir::Encryption) {
            m_mode = std::make_unique<CFB_Encryption>(std::make_unique<OZMST270_Alg3>(sbox), 64);
         } else if(direction == Cipher_Dir::Decryption) {
            m_mode = std::make_unique<CFB_Decryption>(std::make_unique<OZMST270_Alg3>(sbox), 64);
         } else {
            throw Invalid_Argument("Invalid OZMST CFB direction");
         }
      }
      std::string name() const override { return "OZMST270-ALG3-EXPLICIT/CFB64"; }
      Key_Length_Specification key_spec() const override { return Key_Length_Specification(32); }
      bool has_keying_material() const override { return m_mode->has_keying_material(); }
      void clear() override { m_mode->clear(); m_started = false; }
      void reset() override { m_mode->reset(); m_started = false; }
      size_t output_length(size_t n) const override { return n; }
      size_t update_granularity() const override { return 8; }
      size_t ideal_granularity() const override { return m_mode->ideal_granularity(); }
      size_t minimum_final_size() const override { return 0; }
      size_t default_nonce_length() const override { return 8; }
      bool valid_nonce_length(size_t n) const override { return n == 8; }
   private:
      void key_schedule(std::span<const uint8_t> key) override { reset(); m_mode->set_key(key); }
      void start_msg(const uint8_t nonce[], size_t size) override {
         if(size != 8) { throw Invalid_IV_Length(name(), size); }
         m_mode->start(nonce, size); m_started = true;
      }
      size_t process_msg(uint8_t input[], size_t size) override {
         if(!m_started) { throw Invalid_State("OZMST CFB requires an IV"); }
         if(size % 8 != 0) { throw Invalid_Argument("OZMST CFB update requires complete blocks"); }
         return m_mode->process(input, size);
      }
      void finish_msg(secure_vector<uint8_t>& input, size_t offset) override {
         if(!m_started) { throw Invalid_State("OZMST CFB requires an IV"); }
         m_mode->finish(input, offset); m_started = false;
      }
      std::unique_ptr<Cipher_Mode> m_mode;
      bool m_started = false;
};
#endif
}  // namespace Botan
#endif
