/* O‘zMSt 285 algorithm 1, supplied Annex A and derived boundary fixtures.
* Botan is released under the Simplified BSD License (see license.txt)
*/
#include "tests.h"
#if defined(BOTAN_HAS_OZMST285_ALG1)
#include <botan/hex.h>
#include <botan/exceptn.h>
#include <botan/internal/ozmst285_alg1.h>
namespace Botan_Tests {
namespace {
Test::Result ozmst285_alg1_tests() {
   Test::Result result("OZMST285 algorithm 1");
   // Annex A-compatible interpretation of seven printed decimal nibble entries.
   std::vector<uint8_t> table = {
        5, 13, 6, 11, 1, 10, 15, 8, 0, 4, 7, 9, 2, 12, 3, 14,
        8, 7, 2, 14, 15, 3, 11, 6, 1, 12, 13, 10, 5, 4, 9, 0,
        14, 2, 13, 4, 12, 7, 1, 11, 6, 9, 0, 5, 3, 10, 8, 15,
        0, 14, 9, 12, 3, 13, 7, 4, 15, 6, 5, 1, 11, 2, 10, 8,
        3, 10, 7, 2, 4, 12, 9, 1, 14, 13, 15, 8, 0, 5, 11, 6,
        2, 3, 1, 8, 0, 14, 5, 9, 12, 11, 6, 7, 10, 15, 13, 4,
        10, 4, 14, 15, 9, 5, 8, 2, 11, 0, 1, 3, 12, 6, 7, 13,
        11, 9, 10, 1, 6, 4, 13, 15, 3, 5, 14, 0, 8, 7, 2, 12,
        1, 0, 3, 7, 13, 11, 10, 12, 9, 14, 4, 6, 15, 8, 5, 2,
        4, 8, 11, 9, 14, 6, 2, 5, 10, 3, 12, 15, 7, 13, 0, 1,
        9, 12, 15, 0, 2, 1, 14, 10, 5, 8, 11, 13, 4, 3, 6, 7,
        6, 11, 8, 13, 7, 9, 0, 3, 4, 15, 10, 2, 14, 1, 12, 5,
        15, 1, 0, 5, 10, 8, 3, 7, 13, 2, 9, 12, 6, 14, 4, 11,
        12, 5, 4, 10, 11, 2, 6, 13, 8, 7, 3, 14, 1, 0, 15, 9,
        7, 15, 12, 6, 5, 0, 4, 14, 2, 10, 8, 11, 13, 9, 1, 3,
        13, 6, 5, 3, 8, 15, 12, 0, 7, 1, 2, 4, 9, 11, 14, 10
    };
   auto key = Botan::hex_decode("c86ed4b2756df1cd6b6eca81d441809221ab81bba0c7c15044be8feb934f95a2");
   const std::string message = "funksiyaxeshirovaniyainformasionnayatexnologiyakriptograficheska";
   const std::array<size_t, 7> lengths = {0, 1, 31, 32, 33, 63, 64};
   // Only the full message's final value is published; prefixes are C-derived regressions.
   const std::array<std::string, 7> outputs = {"d14b18bf8c62b00af90c47e9e6dc64a52fd578179329e35cebb57bb5e8c35a69",
"fc32fd456d1c890e4402eaab53fd2b940785908879ef1d425c48aacd0f28d477",
"07b87279937192911222294833b503f614ac0321d4dca50cd58eeaa1a2e37425",
"21da1cd87f77277e4538929fa90dce72f5a113f33fcdf139f7395f8d610c1758",
"b22ad9471261d096db0fcbc95b5a12cef9c9cd04b8d0f40dda6e2ed4367ade60",
"87acf00a447f86cb340e98534e1c3e8ee6bd0394e7f246f84285f49d9b3a329a",
"55394f2d84fccd4d8d01d8fef756cd657ebecc3f96f81e5207767447de66e2b6"};
   Botan::OZMST285_Alg1_256 digest(key, table);
   for(size_t i = 0; i < lengths.size(); ++i) {
      const auto input = message.substr(0, lengths[i]);
      const auto expected = Botan::hex_decode(outputs[i]);
      digest.update(input);
      result.test_bin_eq("boundary", digest.final(), expected);
      for(uint8_t b : input) { digest.update(b); }
      result.test_bin_eq("byte streaming and final reset", digest.final(), expected);
   }
   digest.update(message.substr(0, 17));
   auto copy = digest.copy_state();
   auto fresh = digest.new_object();
   // Neither constructor nor clones may retain caller-owned parameter memory.
   key[0] ^= 2; table[0] ^= 1;
   digest.update(message.substr(17));
   std::array<uint8_t, 31> short_output{};
   result.test_throws("short final output", [&] { digest.final(short_output); });
   const auto full = Botan::hex_decode(outputs.back());
   result.test_bin_eq("failed final preserves state", digest.final(), full);
   copy->update(message.substr(17));
   result.test_bin_eq("copy preserves state", copy->final(), full);
   fresh->update(message);
   result.test_bin_eq("new object preserves parameters", fresh->final(), full);
   digest.update("discard"); digest.clear(); digest.update(message);
   result.test_bin_eq("clear preserves parameters", digest.final(), full);
   key[0] |= 1;
   result.test_throws<Botan::Invalid_Argument>("odd R", [&] { Botan::OZMST285_Alg1_256 bad(key, table); });
   key[0] &= 254;
   table[255] = 16;
   result.test_throws<Botan::Invalid_Argument>("non-nibble compression", [&] { Botan::OZMST285_Alg1_256 bad(key, table); });
   table[255] = 0;
   for(size_t n : {size_t(0), size_t(31), size_t(33)}) {
      result.test_throws<Botan::Invalid_Argument>("key length", [&] { Botan::OZMST285_Alg1_256 bad(std::vector<uint8_t>(n), table); });
   }
   for(size_t n : {size_t(0), size_t(255), size_t(257)}) {
      result.test_throws<Botan::Invalid_Argument>("table length", [&] { Botan::OZMST285_Alg1_256 bad(key, std::vector<uint8_t>(n)); });
   }
   return result;
}
BOTAN_REGISTER_TEST_FN("hash", "ozmst285_alg1", ozmst285_alg1_tests);
}  // namespace
}  // namespace Botan_Tests
#endif
