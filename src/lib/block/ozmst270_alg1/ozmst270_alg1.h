/* Botan is released under the Simplified BSD License (see license.txt) */
#ifndef BOTAN_OZMST270_ALG1_H_
#define BOTAN_OZMST270_ALG1_H_
#include <botan/block_cipher.h>
#include <botan/secmem.h>
#if defined(BOTAN_HAS_MODE_CBC)
#include <botan/internal/cbc.h>
#include <botan/exceptn.h>
#endif
namespace Botan {
/** Explicit interpretation of the conflicting section 5.4.5 / Annex A schedules. */
enum class OZMST270_Alg1_Schedule { AnnexA_Left83 = 1, Clause_Right83 = 2 };
/** Internal, variable-time prototype. Key is the explicit 64-byte K||Kf session pair. */
class OZMST270_Alg1 final : public Block_Cipher_Fixed_Params<32,64> {
   public:
      explicit OZMST270_Alg1(OZMST270_Alg1_Schedule schedule);
      std::string name() const override;
      void encrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const override;
      void decrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const override;
      bool has_keying_material() const override { return m_state.size() == 1376; }
      void clear() override { zap(m_state); }
      std::unique_ptr<BlockCipher> new_object() const override { return std::make_unique<OZMST270_Alg1>(m_schedule); }
   private:
      void key_schedule(std::span<const uint8_t> key) override;
      const OZMST270_Alg1_Schedule m_schedule;
      secure_vector<uint8_t> m_state;
};
#if defined(BOTAN_HAS_MODE_CBC)
/** Strict explicit-IV, no-padding adapter over Botan's native CBC implementation. */
class OZMST270_Alg1_CBC final : public Cipher_Mode {
   public:
      OZMST270_Alg1_CBC(OZMST270_Alg1_Schedule schedule, Cipher_Dir direction) {
         auto cipher = std::make_unique<OZMST270_Alg1>(schedule);
         if(direction == Cipher_Dir::Encryption) {
            m_mode = std::make_unique<CBC_Encryption>(std::move(cipher),BlockCipherModePaddingMethod::create("NoPadding"));
         } else if(direction == Cipher_Dir::Decryption) {
            m_mode = std::make_unique<CBC_Decryption>(std::move(cipher),BlockCipherModePaddingMethod::create("NoPadding"));
         } else { throw Invalid_Argument("Invalid OZMST CBC direction"); }
      }
      std::string name() const override { return m_mode->name(); }
      Key_Length_Specification key_spec() const override { return Key_Length_Specification(64); }
      bool has_keying_material() const override { return m_mode->has_keying_material(); }
      void clear() override { m_mode->clear(); m_started = false; }
      void reset() override { m_mode->reset(); m_started = false; }
      size_t output_length(size_t n) const override { return m_mode->output_length(n); }
      size_t update_granularity() const override { return m_mode->update_granularity(); }
      size_t ideal_granularity() const override { return m_mode->ideal_granularity(); }
      size_t minimum_final_size() const override { return 0; }
      size_t default_nonce_length() const override { return 32; }
      bool valid_nonce_length(size_t n) const override { return n == 32; }
   private:
      void key_schedule(std::span<const uint8_t> key) override { reset(); m_mode->set_key(key); }
      void start_msg(const uint8_t nonce[], size_t size) override {
         reset();
         if(size != 32) { throw Invalid_IV_Length(name(),size); }
         if(!has_keying_material()) { throw Invalid_State("OZMST CBC requires a key"); }
         m_mode->start(nonce,size); m_started = true;
      }
      size_t process_msg(uint8_t input[], size_t size) override {
         if(!m_started) { throw Invalid_State("OZMST CBC requires an explicit IV"); }
         if(size % 32 != 0) { throw Invalid_Argument("OZMST CBC update requires complete blocks"); }
         return m_mode->process(input,size);
      }
      void finish_msg(secure_vector<uint8_t>& input, size_t offset) override {
         if(!m_started) { throw Invalid_State("OZMST CBC requires an explicit IV"); }
         m_started = false;
         // Native CBC decryption expects a last block for padding checks; this adapter has no padding.
         if(input.size() == offset) { m_mode->reset(); return; }
         m_mode->finish(input,offset);
      }
      std::unique_ptr<Cipher_Mode> m_mode;
      bool m_started = false;
};
#endif
}  // namespace Botan
#endif
