/* Explicit regression fixtures; truncated encodings are derived, not official vectors.
* Botan is released under the Simplified BSD License (see license.txt)
*/
#include "tests.h"
#if defined(BOTAN_HAS_OZMST270_MAC)
#include <botan/hex.h>
#include <botan/exceptn.h>
#include <botan/internal/ozmst270_mac.h>
namespace Botan_Tests {
namespace {
Test::Result ozmst270_mac_tests() {
   Test::Result result("OZMST270 imitation MAC");
   std::vector<uint8_t> table = {0x4, 0x2, 0xF, 0x5, 0x9, 0x1, 0x0, 0x8, 0xE, 0x3, 0xB, 0xC, 0xD, 0x7, 0xA, 0x6, 0xC, 0x9, 0xF, 0xE, 0x8, 0x1, 0x3, 0xA, 0x2, 0x7, 0x4, 0xD, 0x6, 0x0, 0xB, 0x5, 0xD, 0x8, 0xE, 0xC, 0x7, 0x3, 0x9, 0xA, 0x1, 0x5, 0x2, 0x4, 0x6, 0xF, 0x0, 0xB, 0xE, 0x9, 0xB, 0x2, 0x5, 0xF, 0x7, 0x1, 0x0, 0xD, 0xC, 0x6, 0xA, 0x4, 0x3, 0x8, 0x3, 0xE, 0x5, 0x9, 0x6, 0x8, 0x0, 0xD, 0xA, 0xB, 0x7, 0xC, 0x2, 0x1, 0xF, 0x4, 0x8, 0xF, 0x6, 0xB, 0x1, 0x9, 0xC, 0x5, 0xD, 0x3, 0x7, 0xA, 0x0, 0xE, 0x2, 0x4, 0x9, 0xB, 0xC, 0x0, 0x3, 0x6, 0x7, 0x5, 0x4, 0x8, 0xE, 0xF, 0x1, 0xA, 0x2, 0xD, 0xC, 0x6, 0x5, 0x2, 0xB, 0x0, 0x9, 0xD, 0x3, 0xE, 0x7, 0xA, 0xF, 0x4, 0x1, 0x8};
   const auto key = Botan::hex_decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
   const auto message = Botan::hex_decode("1032547698badcfe112233445566778899");
   const auto expected = Botan::hex_decode("1a3025d7");
   Botan::OZMST270_MAC mac(table);
   result.test_throws("unkeyed update", [&] { mac.update(message); });
   result.test_throws("unkeyed final", [&] { mac.final(); });
   mac.set_key(key); mac.update(std::span(message).first(5)); mac.update(std::span(message).subspan(5));
   std::array<uint8_t, 3> short_output{};
   result.test_throws("short output", [&] { mac.final(short_output); });
   result.test_bin_eq("32-bit fixture after failed final", mac.final(), expected);
   mac.update(message); result.test_bin_eq("final retains key and resets message", mac.final(), expected);
   mac.update(std::span(message).first(8));
   result.test_throws<Botan::Invalid_State>("minimum two blocks", [&] { mac.final(); });
   mac.update(message[8]); result.test_sz_eq("failed final allows completion", mac.final().size(), 4);
   mac.update(message); mac.start(); mac.update(message);
   result.test_bin_eq("start discards pending message", mac.final(), expected);
   result.test_throws<Botan::Invalid_IV_Length>("nonce unsupported", [&] { mac.start(std::vector<uint8_t>(8)); });
   auto fresh = mac.new_object();
   result.test_is_true("new object unkeyed", !fresh->has_keying_material());
   table[0] ^= 1;
   fresh->set_key(key); fresh->update(message); result.test_bin_eq("owned S-box", fresh->final(), expected);
   mac.update(message); result.test_is_true("verify valid tag", mac.verify_mac(expected));
   mac.update(message); auto altered = expected; altered[0] ^= 1;
   result.test_is_true("verify invalid tag", !mac.verify_mac(altered));
   table[0] ^= 1;
   const std::array<size_t, 8> bits = {1,7,8,9,16,24,31,32};
   const std::array<std::string, 8> tags = {"01","6b","d7","ae01","25d7","3025d7","0d98926b","1a3025d7"};
   for(size_t i = 0; i < bits.size(); ++i) {
      Botan::OZMST270_MAC truncated(table, bits[i]); truncated.set_key(key); truncated.update(message);
      result.test_bin_eq("derived tag selection/encoding", truncated.final(), Botan::hex_decode(tags[i]));
   }
   for(size_t bits_bad : {size_t(0),size_t(33)}) {
      result.test_throws<Botan::Invalid_Argument>("invalid width", [&] { Botan::OZMST270_MAC bad(table, bits_bad); });
   }
   result.test_throws<Botan::Invalid_Key_Length>("invalid key size", [&] { mac.set_key(std::vector<uint8_t>(31)); });
   for(size_t n : {size_t(0),size_t(127),size_t(129)}) {
      result.test_throws<Botan::Invalid_Argument>("table length", [&] { Botan::OZMST270_MAC bad{std::vector<uint8_t>(n)}; });
   }
   table[127] = 16;
   result.test_throws<Botan::Invalid_Argument>("non-nibble table", [&] { Botan::OZMST270_MAC bad(table); });
   mac.clear(); result.test_is_true("clear removes key", !mac.has_keying_material());
   return result;
}
BOTAN_REGISTER_TEST_FN("mac", "ozmst270_mac", ozmst270_mac_tests);
}  // namespace
}  // namespace Botan_Tests
#endif
