/* Explicit illustrative vectors, not official O‘zMSt parameter assignments.
* Botan is released under the Simplified BSD License (see license.txt)
*/
#include "tests.h"
#if defined(BOTAN_HAS_OZMST270_ALG3)
#include <botan/exceptn.h>
#include <botan/hex.h>
#include <botan/internal/ozmst270_alg3.h>
#if defined(BOTAN_HAS_MODE_CFB)
#include <botan/internal/cfb.h>
#endif
namespace Botan_Tests {
namespace {
Test::Result ozmst270_alg3_tests() {
   Test::Result result("OZMST270 algorithm 3 block and CFB");
   std::vector<uint8_t> table = {0x4, 0x2, 0xF, 0x5, 0x9, 0x1, 0x0, 0x8, 0xE, 0x3, 0xB, 0xC, 0xD, 0x7, 0xA, 0x6, 0xC, 0x9, 0xF, 0xE, 0x8, 0x1, 0x3, 0xA, 0x2, 0x7, 0x4, 0xD, 0x6, 0x0, 0xB, 0x5, 0xD, 0x8, 0xE, 0xC, 0x7, 0x3, 0x9, 0xA, 0x1, 0x5, 0x2, 0x4, 0x6, 0xF, 0x0, 0xB, 0xE, 0x9, 0xB, 0x2, 0x5, 0xF, 0x7, 0x1, 0x0, 0xD, 0xC, 0x6, 0xA, 0x4, 0x3, 0x8, 0x3, 0xE, 0x5, 0x9, 0x6, 0x8, 0x0, 0xD, 0xA, 0xB, 0x7, 0xC, 0x2, 0x1, 0xF, 0x4, 0x8, 0xF, 0x6, 0xB, 0x1, 0x9, 0xC, 0x5, 0xD, 0x3, 0x7, 0xA, 0x0, 0xE, 0x2, 0x4, 0x9, 0xB, 0xC, 0x0, 0x3, 0x6, 0x7, 0x5, 0x4, 0x8, 0xE, 0xF, 0x1, 0xA, 0x2, 0xD, 0xC, 0x6, 0x5, 0x2, 0xB, 0x0, 0x9, 0xD, 0x3, 0xE, 0x7, 0xA, 0xF, 0x4, 0x1, 0x8};
   const auto key = Botan::hex_decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
   const auto input = Botan::hex_decode("1032547698badcfe");
   const auto expected = Botan::hex_decode("51613f881b9c196f");
   Botan::OZMST270_Alg3 cipher(table);
   std::vector<uint8_t> output(8);
   result.test_throws("encrypt before key", [&] { cipher.encrypt(input, output); });
   cipher.set_key(key);
   cipher.encrypt(input, output);
   result.test_bin_eq("E-TEST block regression", output, expected);
   cipher.decrypt(output, output);
   result.test_bin_eq("in-place decrypt", output, input);
   auto fresh = cipher.new_object();
   result.test_is_true("new object is unkeyed", !fresh->has_keying_material());
   table[0] ^= 1;
   fresh->set_key(key);
   fresh->encrypt(input, output);
   result.test_bin_eq("owned table preserved by new object", output, expected);
   result.test_throws<Botan::Invalid_Key_Length>("short key", [&] { cipher.set_key(std::vector<uint8_t>(31)); });
   cipher.clear();
   result.test_is_true("clear removes key", !cipher.has_keying_material());
   for(size_t size : {size_t(0), size_t(127), size_t(129)}) {
      result.test_throws<Botan::Invalid_Argument>("S-box length", [size] { Botan::OZMST270_Alg3 bad{std::vector<uint8_t>(size)}; });
   }
   table[127] = 16;
   result.test_throws<Botan::Invalid_Argument>("S-box nibble range", [&] { Botan::OZMST270_Alg3 bad(table); });
#if defined(BOTAN_HAS_MODE_CFB)
   table[127] = 0x8;
   table[0] ^= 1;
   const auto iv = Botan::hex_decode("0123456789abcdef");
   const auto message = Botan::hex_decode("1032547698badcfe112233445566778899");
   const auto encrypted = Botan::hex_decode("caf70a43ddace16023eb246fe3b7c82e46");
   Botan::OZMST270_Alg3_CFB64 enc(table, Botan::Cipher_Dir::Encryption);
   enc.set_key(key);
   result.test_throws<Botan::Invalid_IV_Length>("CFB requires explicit IV", [&] { enc.start(); });
   enc.start(iv);
   Botan::secure_vector<uint8_t> buffer(message.begin(), message.end());
   enc.finish(buffer);
   result.test_bin_eq("CFB64 partial-tail regression", buffer, encrypted);
   Botan::OZMST270_Alg3_CFB64 dec(table, Botan::Cipher_Dir::Decryption);
   dec.set_key(key); dec.start(iv); dec.finish(buffer);
   result.test_bin_eq("CFB64 recovery", buffer, message);
   result.test_throws<Botan::Invalid_State>("CFB final requires a new IV", [&] { dec.finish(buffer); });
   enc.start(iv);
   Botan::secure_vector<uint8_t> first(message.begin(), message.begin() + 8);
   enc.update(first);
   Botan::secure_vector<uint8_t> tail(message.begin() + 8, message.end());
   enc.finish(tail);
   first.insert(first.end(), tail.begin(), tail.end());
   result.test_bin_eq("CFB64 fragmented input", first, encrypted);
   result.test_throws<Botan::Invalid_IV_Length>("CFB IV length", [&] { enc.start(std::vector<uint8_t>(7)); });
#endif
   return result;
}
BOTAN_REGISTER_TEST_FN("block", "ozmst270_alg3", ozmst270_alg3_tests);
}  // namespace
}  // namespace Botan_Tests
#endif
