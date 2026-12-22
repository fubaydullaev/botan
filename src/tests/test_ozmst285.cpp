/*
* O‘zMSt 285 explicit parameter tests
* Botan is released under the Simplified BSD License (see license.txt)
*/
#include "tests.h"

#if defined(BOTAN_HAS_OZMST285)
#include <botan/exceptn.h>
#include <botan/hex.h>
#include <botan/internal/ozmst285.h>

namespace Botan_Tests {
namespace {

Test::Result ozmst285_explicit_tests() {
   Test::Result result("OZMST285 explicit S-box");
   std::vector<uint8_t> table(128);
   Botan::GOST_28147_89_Params params("R3411_94_TestParam");
   for(size_t row = 0; row != 8; ++row) {
      for(size_t col = 0; col != 16; ++col) {
         table[16 * row + col] = params.sbox_entry(row, col);
      }
   }
   const auto saved_table = table;
   const std::string message = "Suppose the original message has length = 50 bytes";
   const auto expected = Botan::hex_decode("471aba57a60a770d3a76130635c1fbea4ef14de51f78b4ae57dd893b62f55208");
   Botan::OZMST285_Alg2_Explicit hash(table);
   result.test_sz_eq("no arbitrary-table strength claim", hash.security_level(), size_t(0));
   hash.update(message.substr(0, 17));
   auto copy = hash.copy_state();
   auto fresh = hash.new_object();
   table.assign(128, 255);  // Caller memory must no longer influence any instance.
   hash.update(message.substr(17));
   copy->update(message.substr(17));
   fresh->update(message);
   result.test_bin_eq("Annex C split", hash.final(), expected);
   result.test_bin_eq("Annex C copy with owned table", copy->final(), expected);
   result.test_bin_eq("new object preserves table", fresh->final(), expected);
   hash.update(message);
   result.test_bin_eq("final resets hash", hash.final(), expected);
   hash.update("discard me");
   hash.clear();
   hash.update(message);
   result.test_bin_eq("clear preserves table", hash.final(), expected);
   const std::string first = "This is message, length=32 bytes";
   hash.update(first);
   result.test_bin_eq("Annex C first message", hash.final(),
      Botan::hex_decode("b1c466d37519b82e8319819ff32595e047a28cb6f83eff1c6916a815a637fffa"));
   for(const auto size : {size_t(0), size_t(127), size_t(129)}) {
      result.test_throws<Botan::Invalid_Argument>("reject invalid S-box length", [size] {
         Botan::OZMST285_Alg2_Explicit invalid{std::vector<uint8_t>(size)};
         static_cast<void>(invalid);
      });
   }
   table = saved_table;
   table[127] = 16;
   result.test_throws<Botan::Invalid_Argument>("reject non-nibble S-box entry", [&table] {
      Botan::OZMST285_Alg2_Explicit invalid(table);
   });
   // A second independent set checks K1..K8 row ordering against the existing GOST API.
   Botan::GOST_28147_89_Params alternate("R3411_CryptoPro");
   for(size_t row = 0; row != 8; ++row) {
      for(size_t col = 0; col != 16; ++col) {
         table[16 * row + col] = alternate.sbox_entry(row, col);
      }
   }
   Botan::OZMST285_Alg2_Explicit other(table);
   other.update(message);
   auto gost = Botan::HashFunction::create_or_throw("GOST-R-34.11-94");
   gost->update(message);
   const auto alternate_output = other.final();
   result.test_bin_eq("CryptoPro serialization", alternate_output, gost->final());
   result.test_is_true("explicit table affects output", Botan::hex_encode(alternate_output) != Botan::hex_encode(expected));
   const auto legacy_empty = Botan::hex_decode("981e5f3ca30c841487830f84fb433e13ac1101569b9c13584ac483234cd656c0");
   const auto original_empty = Botan::hex_decode("3f25bc1fbbce27ca10fb1958f319473ae7e17482c3b53ecf47a7e2de8aabe4c8");
   Botan::OZMST285_Alg2_Explicit legacy(table, false);
   Botan::OZMST285_Alg2_Explicit original(table);
   auto legacy_copy = legacy.copy_state();
   auto legacy_fresh = legacy.new_object();
   result.test_bin_eq("original empty rule", original.final(), original_empty);
   result.test_bin_eq("legacy empty rule", legacy.final(), legacy_empty);
   result.test_bin_eq("legacy copy", legacy_copy->final(), legacy_empty);
   result.test_bin_eq("legacy new object", legacy_fresh->final(), legacy_empty);
   legacy.update("discard");
   legacy.clear();
   result.test_bin_eq("legacy clear", legacy.final(), legacy_empty);
   legacy.update(message);
   result.test_bin_eq("nonempty legacy", legacy.final(), alternate_output);
   return result;
}

BOTAN_REGISTER_TEST_FN("hash", "ozmst285_explicit", ozmst285_explicit_tests);
}  // namespace
}  // namespace Botan_Tests
#endif
