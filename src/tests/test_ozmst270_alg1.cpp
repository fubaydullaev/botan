/* Published Annex A CBC known answer plus derived lifecycle tests.
* Botan is released under the Simplified BSD License (see license.txt)
*/
#include "tests.h"
#if defined(BOTAN_HAS_OZMST270_ALG1)
#include <botan/internal/ozmst270_alg1.h>
#include <botan/hex.h>
#include <botan/exceptn.h>
namespace Botan_Tests {
namespace {
Test::Result ozmst270_alg1_tests() {
   Test::Result result("OZMST270 algorithm 1 explicit session");
   using Schedule = Botan::OZMST270_Alg1_Schedule;
   const auto key = Botan::hex_decode("37b60bba0ab160cfdc18f50cdee8e04530b3f8af1432fe511fbb2029112f214347e7694669c546b6fe163a89b0d896d6238b231532c404349cb0c7aa813df96d");
   const auto iv = Botan::hex_decode("2654bb5fa375d89854ea489f9aa88416fd4debbd9b3b40334829f9ee5234c37a");
   const auto plain = Botan::hex_decode("3031323334353637383941424344454630313233343536373839414243444546");
   const auto published = Botan::hex_decode("39e22ff63f771865de95d4c9f6b3fec76cd12d1c5fd0de1a2ebadbd5a3b2fab8");
   Botan::OZMST270_Alg1 cipher(Schedule::AnnexA_Left83);
   auto input = plain;
   result.test_throws("unkeyed cipher",[&] { cipher.encrypt(input); });
   result.test_sz_eq("32-byte block",cipher.block_size(),32);
   result.test_is_true("only K||Kf key size",cipher.valid_keylength(64) && !cipher.valid_keylength(32));
   cipher.set_key(key);
   for(size_t i=0;i<32;++i) { input[i] ^= iv[i]; }
   cipher.encrypt(input); result.test_bin_eq("Annex A CBC first block",input,published);
   cipher.decrypt(input);
   for(size_t i=0;i<32;++i) { input[i] ^= iv[i]; }
   result.test_bin_eq("Annex A inverse block",input,plain);
   auto fresh = cipher.new_object();
   result.test_is_true("new object retains schedule name",fresh->name()==cipher.name());
   result.test_is_true("new object is unkeyed",!fresh->has_keying_material());
   auto multiple = key; cipher.encrypt_n(multiple.data(),multiple.data(),2);cipher.decrypt_n(multiple.data(),multiple.data(),2);
   result.test_bin_eq("two blocks in-place",multiple,key);
   result.test_throws("wrong key size",[&] { cipher.set_key(std::vector<uint8_t>(32)); });
   result.test_throws("reject short expansion",[&] { cipher.set_key(std::vector<uint8_t>(64)); });
   result.test_is_true("failed content rekey clears key",!cipher.has_keying_material());
   cipher.set_key(key);cipher.clear();
   result.test_throws("cleared cipher",[&] { cipher.encrypt(input); });
   result.test_throws("explicit schedule validation",[&] { Botan::OZMST270_Alg1 bad(static_cast<Schedule>(0)); });
   Botan::OZMST270_Alg1 literal(Schedule::Clause_Right83);literal.set_key(key);
   input=plain;for(size_t i=0;i<32;++i) { input[i] ^= iv[i]; } literal.encrypt(input);
   result.test_is_true("literal schedule differs from Annex",input!=published);
#if defined(BOTAN_HAS_MODE_CBC)
   Botan::OZMST270_Alg1_CBC enc(Schedule::AnnexA_Left83,Botan::Cipher_Dir::Encryption);
   Botan::OZMST270_Alg1_CBC dec(Schedule::AnnexA_Left83,Botan::Cipher_Dir::Decryption);
   result.test_throws("CBC unkeyed start",[&] { enc.start(iv); });
   enc.set_key(key);dec.set_key(key);
   Botan::secure_vector<uint8_t> message(plain.begin(),plain.end());
   result.test_throws("CBC requires IV",[&] { enc.finish(message); });
   result.test_throws("CBC rejects empty IV",[&] { enc.start(std::vector<uint8_t>()); });
   result.test_throws("CBC rejects short IV",[&] { enc.start(std::vector<uint8_t>(31)); });
   enc.start(iv);enc.finish(message);result.test_bin_eq("native CBC Annex encryption",message,published);
   dec.start(iv);dec.finish(message);result.test_bin_eq("native CBC Annex decryption",message,plain);
   result.test_throws("CBC finish ends operation",[&] { enc.finish(message); });
   Botan::secure_vector<uint8_t> empty;
   enc.start(iv);enc.finish(empty);result.test_sz_eq("empty CBC encryption",empty.size(),0);
   dec.start(iv);dec.finish(empty);result.test_sz_eq("empty CBC decryption",empty.size(),0);
   enc.start(iv);message.resize(31);
   result.test_throws("CBC rejects partial final",[&] { enc.finish(message); });
   result.test_throws("failed final requires new IV",[&] { enc.finish(empty); });
   enc.start(iv);message.assign(plain.begin(),plain.end());enc.finish(message);
   result.test_bin_eq("CBC recovery",message,published);
   enc.start(iv);message.assign(plain.begin(),plain.end());
   result.test_throws("CBC rejects partial update",[&] { enc.process(message.data(),31); });
   enc.reset();result.test_throws("CBC reset requires IV",[&] { enc.finish(message); });
   enc.clear();result.test_is_true("CBC clear removes key",!enc.has_keying_material());
   result.test_throws("CBC invalid direction",[&] { Botan::OZMST270_Alg1_CBC bad(Schedule::AnnexA_Left83,static_cast<Botan::Cipher_Dir>(7)); });
#endif
   return result;
}
BOTAN_REGISTER_TEST_FN("block","ozmst270_alg1",ozmst270_alg1_tests);
}  // namespace
}  // namespace Botan_Tests
#endif
