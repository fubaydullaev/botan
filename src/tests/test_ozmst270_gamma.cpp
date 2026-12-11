/* Explicit regression fixtures and section 7.1 counter boundary checks.
* Botan is released under the Simplified BSD License (see license.txt)
*/
#include "tests.h"
#if defined(BOTAN_HAS_OZMST270_GAMMA)
#include <botan/hex.h>
#include <botan/exceptn.h>
#include <botan/internal/loadstor.h>
#include <botan/internal/ozmst270_gamma.h>
namespace Botan_Tests {
namespace {
Test::Result ozmst270_gamma_tests() {
   Test::Result result("OZMST270 Gamma");
   std::vector<uint8_t> table = {0x4, 0x2, 0xF, 0x5, 0x9, 0x1, 0x0, 0x8, 0xE, 0x3, 0xB, 0xC, 0xD, 0x7, 0xA, 0x6, 0xC, 0x9, 0xF, 0xE, 0x8, 0x1, 0x3, 0xA, 0x2, 0x7, 0x4, 0xD, 0x6, 0x0, 0xB, 0x5, 0xD, 0x8, 0xE, 0xC, 0x7, 0x3, 0x9, 0xA, 0x1, 0x5, 0x2, 0x4, 0x6, 0xF, 0x0, 0xB, 0xE, 0x9, 0xB, 0x2, 0x5, 0xF, 0x7, 0x1, 0x0, 0xD, 0xC, 0x6, 0xA, 0x4, 0x3, 0x8, 0x3, 0xE, 0x5, 0x9, 0x6, 0x8, 0x0, 0xD, 0xA, 0xB, 0x7, 0xC, 0x2, 0x1, 0xF, 0x4, 0x8, 0xF, 0x6, 0xB, 0x1, 0x9, 0xC, 0x5, 0xD, 0x3, 0x7, 0xA, 0x0, 0xE, 0x2, 0x4, 0x9, 0xB, 0xC, 0x0, 0x3, 0x6, 0x7, 0x5, 0x4, 0x8, 0xE, 0xF, 0x1, 0xA, 0x2, 0xD, 0xC, 0x6, 0x5, 0x2, 0xB, 0x0, 0x9, 0xD, 0x3, 0xE, 0x7, 0xA, 0xF, 0x4, 0x1, 0x8};
   const auto key = Botan::hex_decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
   const auto iv = Botan::hex_decode("0123456789abcdef");
   const auto message = Botan::hex_decode("1032547698badcfe112233445566778899");
   const auto expected = Botan::hex_decode("c00b2a42706d520390cd9699087c320b5c");
   Botan::OZMST270_Gamma gamma(table);
   auto output = message;
   result.test_throws("unkeyed use", [&] { gamma.encipher(output); });
   result.test_throws("IV before key", [&] { gamma.set_iv(iv); });
   gamma.set_key(key);
   result.test_throws<Botan::Invalid_State>("missing IV", [&] { gamma.encipher(output); });
   for(size_t n : {size_t(0), size_t(7), size_t(9)}) {
      result.test_throws<Botan::Invalid_IV_Length>("IV length", [&] { gamma.set_iv(std::vector<uint8_t>(n)); });
   }
   gamma.set_iv(iv); gamma.encipher(output);
   result.test_bin_eq("illustrative Gamma fixture", output, expected);
   gamma.set_iv(iv); gamma.decrypt(output);
   result.test_bin_eq("round trip", output, message);
   gamma.set_iv(iv);
   gamma.cipher(message.data(), output.data(), 5);
   gamma.cipher(message.data() + 5, output.data() + 5, message.size() - 5);
   result.test_bin_eq("partial-block streaming", output, expected);
   gamma.set_iv(iv);
   result.test_bin_eq("generated keystream", gamma.keystream_bytes(17), [&] {
      auto bytes = expected; for(size_t i = 0; i < bytes.size(); ++i) { bytes[i] ^= message[i]; } return bytes;
   }());
   auto fresh = gamma.new_object();
   result.test_is_true("new object unkeyed", !fresh->has_keying_material());
   fresh->set_key(key); fresh->set_iv(iv); output = message; fresh->encipher(output);
   result.test_bin_eq("new object preserves S-box", output, expected);
   result.test_throws<Botan::Not_Implemented>("seeking unsupported", [&] { gamma.seek(0); });
   // Decrypt selected initial register values to synthesize IVs. Expected increments
   // below are literal section 7.1 arithmetic, covering the exact end-around carry.
   const std::array<std::array<uint32_t, 4>, 4> counters = {{{0,0,0x01010101U,0x01010104U},
      {0xffffffffU,0xfefefefbU,0x01010100U,0xffffffffU},
      {0xfefefeffU,0xfefefefcU,0,1}, {0,0xffffffffU,0x01010101U,0x01010104U}}};
   Botan::OZMST270_Alg3 block(table); block.set_key(key);
   for(const auto& item : counters) {
      std::array<uint8_t, 8> seed{}, nonce{}, counter{};
      Botan::store_le(item[0], seed.data()); Botan::store_le(item[1], seed.data() + 4);
      block.decrypt(seed, nonce);
      Botan::store_le(item[2], counter.data()); Botan::store_le(item[3], counter.data() + 4);
      block.encrypt(counter);
      gamma.set_iv(nonce);
      result.test_bin_eq("counter boundary", gamma.keystream_bytes(8), counter);
   }
   gamma.clear(); result.test_is_true("clear removes key", !gamma.has_keying_material());
   gamma.set_key(key); result.test_throws<Botan::Invalid_State>("rekey requires IV", [&] { gamma.encipher(output); });
   return result;
}
BOTAN_REGISTER_TEST_FN("stream", "ozmst270_gamma", ozmst270_gamma_tests);
}  // namespace
}  // namespace Botan_Tests
#endif
