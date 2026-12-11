/* O‘zMSt 270:2024 section 7.6, explicit parameters.
* Botan is released under the Simplified BSD License (see license.txt)
*/
#include <botan/internal/ozmst270_mac.h>
#include <botan/internal/loadstor.h>
#include <botan/internal/rotate.h>
#include <botan/exceptn.h>
#include <botan/mem_ops.h>
#include <algorithm>
namespace Botan {
OZMST270_MAC::OZMST270_MAC(std::span<const uint8_t> sbox, size_t bits) : m_bits(bits) {
   if(bits == 0 || bits > 32) { throw Invalid_Argument("OZMST MAC width must be 1..32 bits"); }
   if(sbox.size() != 128 || std::any_of(sbox.begin(), sbox.end(), [](uint8_t x) { return x > 15; })) {
      throw Invalid_Argument("OZMST MAC requires 128 four-bit S-box entries");
   }
   m_sbox.assign(sbox.begin(), sbox.end());
}
void OZMST270_MAC::reset_message() {
   secure_scrub_memory(m_pending.data(), m_pending.size());
   m_left = m_right = 0; m_position = m_min_bytes = 0;
}
void OZMST270_MAC::clear() { zap(m_key); reset_message(); }
void OZMST270_MAC::key_schedule(std::span<const uint8_t> key) {
   m_key.resize(8);
   for(size_t i = 0; i < 8; ++i) { m_key[i] = load_le<uint32_t>(key.data(), i); }
   reset_message();
}
void OZMST270_MAC::start_msg(std::span<const uint8_t> nonce) {
   if(!nonce.empty()) { throw Invalid_IV_Length(name(), nonce.size()); }
   assert_key_material_set(); reset_message();
}
uint32_t OZMST270_MAC::step(uint32_t value) const {
   uint32_t substituted = 0;
   for(size_t row = 0; row < 8; ++row) {
      substituted |= static_cast<uint32_t>(m_sbox[16 * row + ((value >> (4 * row)) & 15)]) << (4 * row);
   }
   return rotl<11>(substituted);
}
void OZMST270_MAC::block() {
   m_left ^= load_le<uint32_t>(m_pending.data(), 0);
   m_right ^= load_le<uint32_t>(m_pending.data(), 1);
   for(size_t round = 0; round < 16; ++round) {
      if(round % 2 == 0) { m_right ^= step(m_left + m_key[round % 8]); }
      else { m_left ^= step(m_right + m_key[round % 8]); }
   }
   secure_scrub_memory(m_pending.data(), m_pending.size()); m_position = 0;
}
void OZMST270_MAC::add_data(std::span<const uint8_t> input) {
   assert_key_material_set();
   m_min_bytes += std::min(9 - m_min_bytes, input.size());
   for(uint8_t byte : input) {
      m_pending[m_position++] = byte;
      if(m_position == 8) { block(); }
   }
}
void OZMST270_MAC::final_result(std::span<uint8_t> output) {
   assert_key_material_set();
   if(m_min_bytes < 9) { throw Invalid_State("OZMST MAC requires at least two message blocks"); }
   if(m_position != 0) { block(); }  // Pending buffer is already zero-padded.
   const uint32_t selected = m_left >> (32 - m_bits);
   for(size_t i = 0; i < output_length(); ++i) { output[i] = static_cast<uint8_t>(selected >> (8 * i)); }
   reset_message();
}
}  // namespace Botan
