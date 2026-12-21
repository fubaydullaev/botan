/* Botan is released under the Simplified BSD License (see license.txt) */
#include "tests.h"
#if defined(BOTAN_HAS_OZMST285_ALG1)
#include <botan/internal/ozmst285_alg1_128.h>
#include <botan/hex.h>
#include <botan/exceptn.h>
#include <sstream>
#include <array>
namespace Botan_Tests {
namespace {
Test::Result ozmst285_alg1_128_tests() {
   Test::Result result("OZMST285 explicit 128-bit nibble transform");
   using Botan::ozmst285_alg1_128_transform;
   std::istringstream input(Test::read_data_file("ozmst/ozmst285-128-kernel.vec"));std::string line,previous_key;
   std::vector<uint8_t> previous;size_t records=0;
   while(std::getline(input,line)) {
      if(!line.empty() && line.back()=='\r')line.pop_back();
      if(!line.empty() && line.front()=='#')continue;
      std::istringstream row(line);std::vector<std::string> f;std::string field;
      while(std::getline(row,field,'|'))f.push_back(field);
      if(f.size()!=6 || f[0]!="T")throw Botan::Invalid_Argument("Malformed 128-bit kernel record");
      std::array<std::vector<uint8_t>,4> values,before;
      for(size_t i=0;i<4;++i){values[i]=Botan::hex_decode(f[i+1]);if(values[i].size()!=16)throw Botan::Invalid_Argument("Wrong kernel input size");before[i]=values[i];}
      const auto expected=Botan::hex_decode(f[5]);if(expected.size()!=32)throw Botan::Invalid_Argument("Wrong kernel output size");
      if(records%3!=0) {
         result.test_is_true("chain keeps original key",previous_key==f[4]);
         result.test_bin_eq("chained state",std::span<const uint8_t>(previous).first(16),values[0]);
         result.test_bin_eq("chained round key",std::span<const uint8_t>(previous).subspan(16),values[2]);
      }
      auto actual=ozmst285_alg1_128_transform(values[0],values[1],values[2],values[3]);
      result.test_bin_eq("independent 128-bit kernel output",actual,expected);
      for(size_t i=0;i<4;++i)result.test_bin_eq("caller input unchanged",values[i],before[i]);
      previous.assign(actual.begin(),actual.end());previous_key=f[4];actual[0]^=1;
      result.test_bin_eq("owned output/repeated call",ozmst285_alg1_128_transform(values[0],values[1],values[2],values[3]),expected);++records;
   }
   if(records!=96)throw Botan::Invalid_Argument("Incomplete 128-bit kernel corpus");
   auto shared=Botan::hex_decode("140102030405060708090a0b0c0d0e0f"),before=shared;
   const auto oracle=Botan::hex_decode("6cc8ae4a381a6838ab828ce825e2a66116edec6de28dc2ed6ae7626b68af84c1");
   result.test_bin_eq("all inputs alias",ozmst285_alg1_128_transform(shared,shared,shared,shared),oracle);
   result.test_bin_eq("aliased caller input unchanged",shared,before);
   for(size_t position=0;position<4;++position)for(size_t length:std::array<size_t,3>{0,15,17}) {
      std::array<std::vector<uint8_t>,4> values{shared,shared,shared,shared};values[position].resize(length);
      result.test_throws("invalid input length",[&]{ozmst285_alg1_128_transform(values[0],values[1],values[2],values[3]);});
   }
   for(uint8_t r=0;r<16;++r) {
      auto key=shared;key[0]=static_cast<uint8_t>(0x10|r);const auto original=key;
      if(r==4||r==6||r==8||r==10)result.test_sz_eq("valid second nibble",ozmst285_alg1_128_transform(shared,shared,shared,key).size(),32);
      else result.test_throws("invalid second nibble",[&]{ozmst285_alg1_128_transform(shared,shared,shared,key);});
      result.test_bin_eq("R validation leaves caller key",key,original);
   }

   std::istringstream framed(Test::read_data_file("ozmst/ozmst285-128-framed.vec"));
   size_t framed_records=0;
   while(std::getline(framed,line)) {
      if(!line.empty() && line.back()=='\r')line.pop_back();
      if(!line.empty() && line.front()=='#')continue;
      std::istringstream row(line);std::vector<std::string> f;std::string field;
      while(std::getline(row,field,'|')) f.push_back(field);
      if(f.size()!=5 || f[0]!="F") throw Botan::Invalid_Argument("Malformed framing record");
      auto key=Botan::hex_decode(f[1]),message=Botan::hex_decode(f[2]),trailers=Botan::hex_decode(f[3]);
      const auto before=trailers;
      result.test_bin_eq("explicit framing",Botan::ozmst285_alg1_128_digest_framed(message,trailers,key),Botan::hex_decode(f[4]));
      result.test_bin_eq("trailers unchanged",trailers,before);
      ++framed_records;
   }
   result.test_sz_eq("framing record count",framed_records,96);
   for(size_t length : std::array<size_t,6>{0,16,31,33,63,65}) {
      std::vector<uint8_t> trailers(length);
      result.test_throws("invalid trailer extent",[&]{
         Botan::ozmst285_alg1_128_digest_framed({},trailers,shared);
      });
   }
   return result;
}
BOTAN_REGISTER_TEST_FN("hash","ozmst285_alg1_128",ozmst285_alg1_128_tests);
}
}
#endif
