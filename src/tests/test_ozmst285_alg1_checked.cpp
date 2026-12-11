/* Botan is released under the Simplified BSD License (see license.txt) */
#include "tests.h"
#if defined(BOTAN_HAS_OZMST285_ALG1)
#include <botan/internal/ozmst285_alg1.h>
#include <botan/internal/ozmst285_alg1_checked.h>
#include <botan/hex.h>
#include <botan/exceptn.h>
#include <sstream>
#include <set>
namespace Botan_Tests {
namespace {
Test::Result ozmst285_alg1_checked_tests() {
   Test::Result result("OZMST285 functional-checked digests");
   using Source=Botan::OZMST285_Alg1_R_Source;
   std::istringstream input(Test::read_data_file("ozmst/ozmst285-checked-digest.vec"));std::string line;
   std::set<std::string> unique;size_t records=0;
   std::vector<uint8_t> last_key,last_table;
   while(std::getline(input,line)) {
      if(!line.empty() && line.back()=='\r')line.pop_back();
      if(!line.empty() && line.front()=='#')continue;
      if(!unique.insert(line).second)throw Botan::Invalid_Argument("Duplicate checked digest record");
      std::istringstream row(line);std::vector<std::string> f;std::string field;
      while(std::getline(row,field,'|'))f.push_back(field);
      if(f.size()!=5 || f[0]!="F")throw Botan::Invalid_Argument("Malformed checked digest record");
      auto key=Botan::hex_decode(f[1]),table=Botan::hex_decode(f[2]),message=Botan::hex_decode(f[3]),expected=Botan::hex_decode(f[4]);
      if(key.size()!=32 || table.size()!=256 || message.size()>1024 || expected.size()!=32)throw Botan::Invalid_Argument("Invalid checked digest field size");
      auto hash=Botan::make_ozmst285_alg1_functional_hash(key,table);
      result.test_is_true("selected R source",hash->name()=="OZMST285-ALG1-256-CLAUSE-SECOND-R");
      result.test_sz_eq("no approved security strength",hash->security_level(),0);
      const size_t prefix=std::min<size_t>(17,message.size());hash->update(std::span<const uint8_t>(message).first(prefix));
      auto copy=hash->copy_state(),fresh=hash->new_object();
      result.test_is_true("copy retains source name",copy->name()==hash->name());result.test_is_true("fresh retains source name",fresh->name()==hash->name());
      key[0]^=2;table[0]^=1;
      hash->update(std::span<const uint8_t>(message).subspan(prefix));
      result.test_bin_eq("independent checked digest",hash->final(),expected);
      for(size_t i=prefix;i<message.size();++i)copy->update(message[i]);
      result.test_bin_eq("stream copy retains R",copy->final(),expected);
      fresh->update(message);result.test_bin_eq("new object retains parameters/source",fresh->final(),expected);
      hash->update(message);result.test_bin_eq("final reset retains R",hash->final(),expected);
      hash->update(message);std::array<uint8_t,31> short_output{};
      result.test_throws("failed final retains source/stream",[&]{hash->final(short_output);});
      result.test_bin_eq("failed final stream",hash->final(),expected);
      hash->update("discard");hash->clear();hash->update(message);result.test_bin_eq("clear retains R",hash->final(),expected);
      last_key=Botan::hex_decode(f[1]);last_table=Botan::hex_decode(f[2]);++records;
   }
   if(records!=48)throw Botan::Invalid_Argument("Incomplete checked digest corpus");
   auto singular=std::vector<uint8_t>(32);singular[1]=10;
   Botan::OZMST285_Alg1_256 explicit_singular(singular,last_table,Source::Clause_SecondByte);
   result.test_throws("rejects singular actual maps",[&]{Botan::make_ozmst285_alg1_functional_hash(singular,last_table);});
   const auto annex=Botan::hex_decode("c86ed4b2756df1cd6b6eca81d441809221ab81bba0c7c15044be8feb934f95a2");
   Botan::OZMST285_Alg1_256 explicit_annex(annex,last_table);
   result.test_throws("rejects noninvertible Annex maps",[&]{Botan::make_ozmst285_alg1_functional_hash(annex,last_table);});
   for(size_t size:{size_t(0),size_t(16),size_t(31),size_t(33)}) {
      result.test_throws("checked key exact size",[&]{Botan::make_ozmst285_alg1_functional_hash(std::vector<uint8_t>(size),last_table);});
   }
   for(size_t size:{size_t(0),size_t(255),size_t(257)}) {
      result.test_throws("checked table exact size",[&]{Botan::make_ozmst285_alg1_functional_hash(last_key,std::vector<uint8_t>(size));});
   }
   last_table[17]=16;
   result.test_throws("rejects invalid compression entry",[&]{Botan::make_ozmst285_alg1_functional_hash(last_key,last_table);});
   return result;
}
BOTAN_REGISTER_TEST_FN("hash","ozmst285_alg1_checked",ozmst285_alg1_checked_tests);
}
}
#endif
