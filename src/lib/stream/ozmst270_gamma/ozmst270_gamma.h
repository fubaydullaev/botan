/* Botan is released under the Simplified BSD License (see license.txt) */
#ifndef BOTAN_OZMST270_GAMMA_H_
#define BOTAN_OZMST270_GAMMA_H_
#include <botan/stream_cipher.h>
#include <botan/internal/ozmst270_alg3.h>
#include <array>
namespace Botan {
/** O‘zMSt 270 sections 7.1/7.4, explicit K1..K8 table and 8-byte IV. */
class OZMST270_Gamma final : public StreamCipher {
   public:
      explicit OZMST270_Gamma(std::span<const uint8_t> sbox) : m_cipher(sbox), m_sbox(sbox.begin(), sbox.end()) {}
      ~OZMST270_Gamma() override { clear(); }
      std::string name() const override { return "OZMST270-ALG3-EXPLICIT/GAMMA"; }
      Key_Length_Specification key_spec() const override { return Key_Length_Specification(32); }
      bool has_keying_material() const override { return m_cipher.has_keying_material(); }
      size_t default_iv_length() const override { return 8; }
      bool valid_iv_length(size_t n) const override { return n == 8; }
      size_t buffer_size() const override { return 8; }
      bool supports_seek() const override { return false; }
      void seek(uint64_t) override;
      std::optional<uint64_t> remaining_keystream_bytes() const override { return {}; }
      std::unique_ptr<StreamCipher> new_object() const override { return std::make_unique<OZMST270_Gamma>(m_sbox); }
      void clear() override;
   private:
      void key_schedule(std::span<const uint8_t> key) override;
      void set_iv_bytes(const uint8_t iv[], size_t length) override;
      void cipher_bytes(const uint8_t in[], uint8_t out[], size_t length) override;
      void next_block();
      OZMST270_Alg3 m_cipher;
      std::vector<uint8_t> m_sbox;
      std::array<uint8_t, 8> m_stream{};
      uint32_t m_low = 0, m_high = 0;
      size_t m_used = 8;
      bool m_ready = false;
};
}  // namespace Botan
#endif
