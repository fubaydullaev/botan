/* Botan is released under the Simplified BSD License (see license.txt) */
#ifndef BOTAN_OZMST270_MAC_H_
#define BOTAN_OZMST270_MAC_H_
#include <botan/mac.h>
#include <botan/secmem.h>
#include <array>
#include <vector>
namespace Botan {
/** Section 7.6, explicit K1..K8 table; tag width 1..32 bits.
* Selected high bits of N1 are right-aligned, encoded little-endian with zero
* unused bits. This prototype serialization is not a production PKI profile.
*/
class OZMST270_MAC final : public MessageAuthenticationCode {
   public:
      OZMST270_MAC(std::span<const uint8_t> sbox, size_t bits = 32);
      ~OZMST270_MAC() override { clear(); }
      std::string name() const override { return "OZMST270-ALG3-MAC-EXPLICIT(" + std::to_string(m_bits) + ")"; }
      Key_Length_Specification key_spec() const override { return Key_Length_Specification(32); }
      size_t output_length() const override { return (m_bits + 7) / 8; }
      bool has_keying_material() const override { return m_key.size() == 8; }
      std::unique_ptr<MessageAuthenticationCode> new_object() const override { return std::make_unique<OZMST270_MAC>(m_sbox, m_bits); }
      void clear() override;
   private:
      void key_schedule(std::span<const uint8_t> key) override;
      void start_msg(std::span<const uint8_t> nonce) override;
      void add_data(std::span<const uint8_t> input) override;
      void final_result(std::span<uint8_t> output) override;
      void reset_message();
      void block();
      uint32_t step(uint32_t value) const;
      size_t m_bits;
      std::vector<uint8_t> m_sbox;
      secure_vector<uint32_t> m_key;
      std::array<uint8_t, 8> m_pending{};
      uint32_t m_left = 0, m_right = 0;
      size_t m_position = 0, m_min_bytes = 0;
};
}  // namespace Botan
#endif
