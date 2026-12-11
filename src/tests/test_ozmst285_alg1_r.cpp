/* Botan is released under the Simplified BSD License (see license.txt) */
#include "tests.h"
#if defined(BOTAN_HAS_OZMST285_ALG1)
#include <botan/internal/ozmst285_alg1.h>
#include <botan/hex.h>
#include <botan/exceptn.h>
#include <sstream>
#include <set>
namespace Botan_Tests {
namespace {
Test::Result ozmst285_alg1_r_tests() {
   Test::Result result("OZMST285 explicit R-source interpretations");
   using Source=Botan::OZMST285_Alg1_R_Source;
   std::istringstream input(Test::read_data_file("ozmst/ozmst285-r-source.vec"));std::string line;
   std::set<std::string> unique;size_t records=0;
   std::vector<uint8_t> last_key,last_table;
   while(std::getline(input,line)) {
      if(!line.empty() && line.back()=='\r')line.pop_back();
      if(!line.empty() && line.front()=='#')continue;
      if(!unique.insert(line).second)throw Botan::Invalid_Argument("Duplicate R-source record");
      std::istringstream row(line);std::vector<std::string> f;std::string field;
      while(std::getline(row,field,'|'))f.push_back(field);
      if(f.size()!=5 || (f[0]!="ANNEX-FIRST" && f[0]!="CLAUSE-SECOND"))throw Botan::Invalid_Argument("Malformed R-source record");
      auto key=Botan::hex_decode(f[1]),table=Botan::hex_decode(f[2]),message=Botan::hex_decode(f[3]),expected=Botan::hex_decode(f[4]);
      if(key.size()!=32 || table.size()!=256 || message.size()>1024 || expected.size()!=32)throw Botan::Invalid_Argument("Invalid R-source field size");
      const auto source=f[0]=="ANNEX-FIRST"?Source::AnnexA_FirstByte:Source::Clause_SecondByte;
      Botan::OZMST285_Alg1_256 hash(key,table,source);
      result.test_is_true("selected R source",hash.r_source()==source);
      result.test_sz_eq("no approved security strength",hash.security_level(),0);
      const size_t prefix=std::min<size_t>(17,message.size());hash.update(std::span<const uint8_t>(message).first(prefix));
      auto copy=hash.copy_state(),fresh=hash.new_object();
      result.test_is_true("copy retains source name",copy->name()==hash.name());result.test_is_true("fresh retains source name",fresh->name()==hash.name());
      key[0]^=2;table[0]^=1;
      hash.update(std::span<const uint8_t>(message).subspan(prefix));
      result.test_bin_eq("independent R-source digest",hash.final(),expected);
      for(size_t i=prefix;i<message.size();++i)copy->update(message[i]);
      result.test_bin_eq("stream copy retains R",copy->final(),expected);
      fresh->update(message);result.test_bin_eq("new object retains parameters/source",fresh->final(),expected);
      hash.update(message);result.test_bin_eq("final reset retains R",hash.final(),expected);
      hash.update(message);std::array<uint8_t,31> short_output{};
      result.test_throws("failed final retains source/stream",[&]{hash.final(short_output);});
      result.test_bin_eq("failed final stream",hash.final(),expected);
      hash.update("discard");hash.clear();hash.update(message);result.test_bin_eq("clear retains R",hash.final(),expected);
      last_key=Botan::hex_decode(f[1]);last_table=Botan::hex_decode(f[2]);++records;
   }
   if(records!=80)throw Botan::Invalid_Argument("Incomplete R-source corpus");
   last_key[0]|=1;
   for(uint8_t r:std::array<uint8_t,2>{10,120}) {
      last_key[1]=r;Botan::OZMST285_Alg1_256 hash(last_key,last_table,Source::Clause_SecondByte);
      result.test_is_true("clause ignores odd first byte",hash.r_source()==Source::Clause_SecondByte);
   }
   result.test_throws("Annex selected byte must be even",[&]{Botan::OZMST285_Alg1_256 hash(last_key,last_table);});
   for(uint8_t r:std::array<uint8_t,7>{0,8,9,11,121,122,255}) {
      last_key[1]=r;result.test_throws("clause selected R range/parity",[&]{Botan::OZMST285_Alg1_256 hash(last_key,last_table,Source::Clause_SecondByte);});
   }
   result.test_throws("invalid R-source enum",[&]{Botan::OZMST285_Alg1_256 hash(last_key,last_table,static_cast<Source>(0));});
   return result;
}
BOTAN_REGISTER_TEST_FN("hash","ozmst285_alg1_r",ozmst285_alg1_r_tests);
}
}
#endif
