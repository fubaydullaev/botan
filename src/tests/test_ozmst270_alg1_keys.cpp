/* Botan is released under the Simplified BSD License (see license.txt) */
#include "tests.h"
#if defined(BOTAN_HAS_OZMST270_ALG1)
#include <botan/internal/ozmst270_alg1_keys.h>
#include <botan/internal/ozmst270_alg1.h>
#include <botan/hex.h>
#include <botan/exceptn.h>
#include <algorithm>
#include <array>
#include <set>
#include <sstream>
#include <stdexcept>
namespace Botan_Tests {
namespace {
Test::Result ozmst270_alg1_keys_tests() {
   Test::Result result("OZMST270 explicit functional-key preparation");
   using Botan::prepare_ozmst270_alg1_keys;
   using Botan::refresh_ozmst270_alg1_keys;
   using Schedule=Botan::OZMST270_Alg1_Schedule;
   size_t records=0;std::set<std::string> keys;
   std::istringstream input(Test::read_data_file("ozmst/ozmst270-key-preparation.vec"));std::string line;
   while(std::getline(input,line)) {
      if(!line.empty() && line.back()=='\r')line.pop_back();
      if(!line.empty() && line.front()=='#')continue;
      std::istringstream row(line);std::vector<std::string> fields;std::string field;
      while(std::getline(row,field,'|'))fields.push_back(field);
      if(fields.size()!=11 || fields[0]!="P")throw Botan::Invalid_Argument("Malformed key preparation transcript");
      std::array<std::vector<uint8_t>,10> values;
      for(size_t i=0;i<10;++i) {
         values[i]=Botan::hex_decode(fields[i+1]);
         if(values[i].size()!=32)throw Botan::Invalid_Argument("Invalid key transcript byte length");
      }
      if(!keys.insert(fields[1]).second)throw Botan::Invalid_Argument("Duplicate key transcript record");
      size_t calls=0;
      // Replay independently calculated TEST-only SHA/HMAC results. This does
      // not implement or assign either hash as an OZMST production binding.
      auto material=prepare_ozmst270_alg1_keys(values[0],[&](auto message,auto output) {
         result.test_bin_eq("initial hash input",message,values[0]);
         result.test_sz_eq("initial hash capacity",output.size(),32);
         std::copy(values[1].begin(),values[1].end(),output.begin());++calls;return 32;
      });
      for(size_t stage=0;stage<3;++stage) {
         result.test_bin_eq("K retained",std::span<const uint8_t>(material).first(32),values[0]);
         result.test_bin_eq("reference Kf",std::span<const uint8_t>(material).subspan(32),values[1+stage]);
         for(size_t mode=0;mode<2;++mode) {
            Botan::OZMST270_Alg1 cipher(mode==0?Schedule::AnnexA_Left83:Schedule::Clause_Right83);cipher.set_key(material);
            std::vector<uint8_t> block(32),plain(32);for(size_t i=0;i<32;++i)plain[i]=block[i]=static_cast<uint8_t>(i);
            cipher.encrypt(block);result.test_bin_eq("independent refreshed-key ciphertext",block,values[4+2*stage+mode]);
            cipher.decrypt(block);result.test_bin_eq("refreshed-key inverse",block,plain);
         }
         if(stage<2) {
            material=refresh_ozmst270_alg1_keys(material,[&](auto key,auto message,auto output) {
               result.test_bin_eq("refresh hash key",key,values[0]);
               result.test_bin_eq("previous Kf as message",message,values[1+stage]);
               result.test_sz_eq("refresh hash capacity",output.size(),32);
               std::copy(values[stage+2].begin(),values[stage+2].end(),output.begin());++calls;return 32;
            });
         }
      }
      result.test_sz_eq("one initial and two refresh calls",calls,3);++records;
   }
   if(records!=4)throw Botan::Invalid_Argument("Incomplete key preparation transcript");
   std::vector<uint8_t> explicit_key(64,0x6b);
   auto copy=prepare_ozmst270_alg1_keys(explicit_key,{});
   explicit_key[0]=0;result.test_sz_eq("explicit material owns a copy",copy[0],0x6b);
   size_t calls=0;
   prepare_ozmst270_alg1_keys(copy,[&](auto,auto){++calls;return 0;});
   result.test_sz_eq("explicit material does not hash",calls,0);
   for(size_t n:std::array<size_t,5>{0,31,33,63,65}) {
      result.test_throws("invalid preparation length before hash",[&]{prepare_ozmst270_alg1_keys(std::vector<uint8_t>(n),[&](auto,auto){++calls;return 32;});});
   }
   for(size_t n:std::array<size_t,5>{0,31,32,63,65}) {
      result.test_throws("invalid refresh length before hash",[&]{refresh_ozmst270_alg1_keys(std::vector<uint8_t>(n),[&](auto,auto,auto){++calls;return 32;});});
   }
   result.test_sz_eq("no invalid-input callback",calls,0);
   result.test_throws("missing initial hash",[&]{prepare_ozmst270_alg1_keys(std::vector<uint8_t>(32),{});});
   result.test_throws("missing refresh hash",[&]{refresh_ozmst270_alg1_keys(copy,{});});
   for(size_t count:std::array<size_t,6>{0,16,31,33,64,static_cast<size_t>(-1)}) {
      result.test_throws("bad initial hash size",[&]{prepare_ozmst270_alg1_keys(std::vector<uint8_t>(32),[&](auto,auto output){std::fill(output.begin(),output.end(),7);return count;});});
      result.test_throws("bad refresh hash size",[&]{refresh_ozmst270_alg1_keys(copy,[&](auto,auto,auto output){std::fill(output.begin(),output.end(),7);return count;});});
   }
   std::vector<uint8_t> key(32,9);
   auto material=prepare_ozmst270_alg1_keys(key,[&](auto message,auto output) {
      result.test_bin_eq("snapshot hash input",message,std::vector<uint8_t>(32,9));
      std::fill(key.begin(),key.end(),7);std::fill(output.begin(),output.end(),5);return 32;
   });
   result.test_bin_eq("external mutation cannot replace K",std::span<const uint8_t>(material).first(32),std::vector<uint8_t>(32,9));
   auto next=refresh_ozmst270_alg1_keys(material,[&](auto k,auto message,auto output) {
      result.test_bin_eq("snapshot refresh key",k,std::vector<uint8_t>(32,9));
      result.test_bin_eq("snapshot previous Kf",message,std::vector<uint8_t>(32,5));
      std::fill(material.begin(),material.end(),0);std::fill(output.begin(),output.end(),6);return 32;
   });
   result.test_bin_eq("refresh retains snapshot K",std::span<const uint8_t>(next).first(32),std::vector<uint8_t>(32,9));
   result.test_bin_eq("refresh returns hash result",std::span<const uint8_t>(next).subspan(32),std::vector<uint8_t>(32,6));
   try {
      prepare_ozmst270_alg1_keys(key,[](auto,auto output)->size_t{std::fill(output.begin(),output.end(),7);throw std::logic_error("initial test error");});
      result.test_failure("initial callback exception was swallowed");
   } catch(const std::logic_error& error) { result.test_is_true("initial exception propagated",std::string(error.what())=="initial test error"); }
   try {
      refresh_ozmst270_alg1_keys(copy,[](auto,auto,auto output)->size_t{std::fill(output.begin(),output.end(),7);throw std::logic_error("refresh test error");});
      result.test_failure("refresh callback exception was swallowed");
   } catch(const std::logic_error& error) { result.test_is_true("refresh exception propagated",std::string(error.what())=="refresh test error"); }
   return result;
}
BOTAN_REGISTER_TEST_FN("block","ozmst270_alg1_keys",ozmst270_alg1_keys_tests);
}
}
#endif
