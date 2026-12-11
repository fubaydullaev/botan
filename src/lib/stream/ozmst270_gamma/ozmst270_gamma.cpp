/* O‘zMSt 270 algorithm 3 Gamma mode, sections 7.1 and 7.4.
* Botan is released under the Simplified BSD License (see license.txt)
*/
#include <botan/internal/ozmst270_gamma.h>
#include <botan/internal/loadstor.h>
#include <botan/exceptn.h>
#include <botan/mem_ops.h>
namespace Botan {
void OZMST270_Gamma::clear() {
   m_cipher.clear();
   secure_scrub_memory(m_stream.data(), m_stream.size());
   m_low = m_high = 0; m_used = 8; m_ready = false;
}
void OZMST270_Gamma::key_schedule(std::span<const uint8_t> key) {
   clear(); m_cipher.set_key(key);
}
void OZMST270_Gamma::set_iv_bytes(const uint8_t iv[], size_t length) {
   if(length != 8) { throw Invalid_IV_Length(name(), length); }
   assert_key_material_set();
   m_cipher.encrypt(iv, m_stream.data());
   m_low = load_le<uint32_t>(m_stream.data(), 0);
   m_high = load_le<uint32_t>(m_stream.data(), 1);
   m_used = 8; m_ready = true;
}
void OZMST270_Gamma::next_block() {
   m_low += 0x01010101U;
   const uint64_t added = static_cast<uint64_t>(m_high) + 0x01010104U;
   // Section 7.1 uses end-around carry, preserving the all-one representation.
   m_high = static_cast<uint32_t>(added) + static_cast<uint32_t>(added >> 32);
   store_le(m_low, m_stream.data());
   store_le(m_high, m_stream.data() + 4);
   m_cipher.encrypt(m_stream.data());
   m_used = 0;
}
void OZMST270_Gamma::cipher_bytes(const uint8_t in[], uint8_t out[], size_t length) {
   assert_key_material_set();
   if(!m_ready) { throw Invalid_State("OZMST Gamma requires an explicit IV"); }
   for(size_t i = 0; i < length; ++i) {
      if(m_used == 8) { next_block(); }
      out[i] = in[i] ^ m_stream[m_used++];
   }
}
void OZMST270_Gamma::seek(uint64_t) { throw Not_Implemented("OZMST Gamma does not support seek"); }
}  // namespace Botan
