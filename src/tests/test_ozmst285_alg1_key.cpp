/* Botan is released under the Simplified BSD License (see license.txt) */
#include "tests.h"
#if defined(BOTAN_HAS_OZMST285_ALG1)
#include <botan/internal/ozmst285_alg1_key.h>
#include <botan/hex.h>
#include <botan/system_rng.h>
#include <sstream>
#include <array>
#include <algorithm>
namespace Botan_Tests {
namespace {
using Width=Botan::OZMST285_Alg1_Key_Width;
using Botan::inspect_ozmst285_alg1_key;
using Botan::generate_ozmst285_alg1_key;
using Botan::OZMST285_Alg1_Key_Limit;
class Replay final : public Botan::RandomNumberGenerator {
   public:
      explicit Replay(std::vector<std::vector<uint8_t>> values) : m_values(std::move(values)) {}
      bool accepts_input() const override { return false; }
      bool is_seeded() const override { return true; }
      void clear() override {}
      std::string name() const override { return "OZMST controlled TEST key entropy"; }
      size_t calls=0;
      bool fail=false;
   private:
      void fill_bytes_with_input(std::span<uint8_t> out,std::span<const uint8_t>) override {
         if(!std::all_of(out.begin(),out.end(),[](uint8_t b){return b==0;}))throw Botan::Invalid_State("Candidate not cleared");
         ++calls;
         if(fail) { out[0]=99;throw Botan::Invalid_State("entropy failed"); }
         if(calls>m_values.size() || out.size()!=m_values[calls-1].size())throw Botan::Invalid_State("Unexpected entropy request");
         std::copy(m_values[calls-1].begin(),m_values[calls-1].end(),out.begin());
      }
      std::vector<std::vector<uint8_t>> m_values;
};
Width parse_width(const std::string& text) {
   if(text=="4")return Width::Nibbles128;
   if(text=="8")return Width::Bytes256;
   throw Botan::Invalid_Argument("Invalid functional key width");
}
size_t small_number(const std::string& text) {
   if(text.empty() || text.size()>2 || !std::all_of(text.begin(),text.end(),[](char c){return c>='0'&&c<='9';}))throw Botan::Invalid_Argument("Invalid functional key field");
   return std::stoul(text);
}
Test::Result functional_key_tests() {
   Test::Result result("OZMST285 functional mixing keys");
   std::istringstream input(Test::read_data_file("ozmst/ozmst285-functional-keys.vec"));std::string line;size_t reports=0,traces=0;
   while(std::getline(input,line)) {
      if(!line.empty() && line.back()=='\r')line.pop_back();
      if(!line.empty() && line.front()=='#')continue;
      std::istringstream row(line);std::vector<std::string> f;std::string field;
      while(std::getline(row,field,'|'))f.push_back(field);
      if(f.size()!=7)throw Botan::Invalid_Argument("Malformed functional key record");
      const auto width=parse_width(f[1]);
      if(f[0]=="V") {
         auto key=Botan::hex_decode(f[2]);const auto before=key;const auto report=inspect_ozmst285_alg1_key(key,width);
         result.test_is_true("independent R range",report.r_in_range==(small_number(f[3])==1));
         result.test_sz_eq("independent left mixing rank",report.left_rank,small_number(f[4]));
         result.test_sz_eq("independent right mixing rank",report.right_rank,small_number(f[5]));
         result.test_is_true("independent functional validity",report.functional_valid()==(small_number(f[6])==1));
         result.test_bin_eq("inspection preserves caller key",key,before);++reports;
      } else {
         if(f[0]!="G")throw Botan::Invalid_Argument("Unknown functional key record");
         Replay rng({Botan::hex_decode(f[2]),Botan::hex_decode(f[3]),Botan::hex_decode(f[4])});
         auto generated=generate_ozmst285_alg1_key(width,rng,3);
         result.test_bin_eq("independent generated key",generated.key,Botan::hex_decode(f[5]));
         result.test_sz_eq("independent attempt count",generated.attempts,small_number(f[6]));
         result.test_sz_eq("entropy trace consumed",rng.calls,3);++traces;
      }
   }
   if(reports!=145 || traces!=2)throw Botan::Invalid_Argument("Incomplete functional key corpus");
   for(auto width:{Width::Nibbles128,Width::Bytes256}) {
      const bool nibble=width==Width::Nibbles128;const size_t size=nibble?16:32;
      const auto identity=Botan::hex_decode(nibble?"10001000010001000010001000010001":"0100000001000000000100000001000000000100000001000000000100000001");
      std::array<size_t,256> counts{};size_t rejected=0;
      for(size_t raw=0;raw<(nibble?16:256);++raw) {
         auto candidate=identity;
         if(nibble)candidate[0]=static_cast<uint8_t>(0x10|raw);else candidate[1]=static_cast<uint8_t>(raw);
         auto expected=candidate;
         if(nibble)expected[0]=static_cast<uint8_t>(0x10|(4+2*(raw&3)));else expected[1]=static_cast<uint8_t>(10+2*(raw%56));
         const bool range=nibble||raw<224;
         if(range)++counts[nibble?expected[0]&15:expected[1]];else ++rejected;
         const bool valid=range&&inspect_ozmst285_alg1_key(expected,width).functional_valid();Replay rng({candidate});
         try {
            const auto generated=generate_ozmst285_alg1_key(width,rng,1);
            result.test_is_true("accepted exactly functional keys",valid);result.test_bin_eq("exhaustive R mapping",generated.key,expected);
         }catch(const OZMST285_Alg1_Key_Limit& e) {
            result.test_is_true("rejected exactly invalid candidates",!valid);result.test_sz_eq("bounded rejected attempt",e.attempts(),1);
         }
         result.test_sz_eq("one full-key request",rng.calls,1);
      }
      for(size_t r=0;r<(nibble?16:256);++r)result.test_sz_eq("equal R preimages",counts[r],(r&1)==0 && (nibble?r>=4&&r<=10:r>=10&&r<=120)?4:0);
      result.test_sz_eq("range rejections",rejected,nibble?0:32);
      Replay zeros({std::vector<uint8_t>(size),std::vector<uint8_t>(size)});
      try { generate_ozmst285_alg1_key(width,zeros,2);result.test_failure("limit not enforced"); }
      catch(const OZMST285_Alg1_Key_Limit& e) { result.test_sz_eq("limit count",e.attempts(),2); }
      result.test_sz_eq("limit entropy draws",zeros.calls,2);
      Replay broken({});broken.fail=true;
      result.test_throws("entropy exception", "entropy failed",[&]{generate_ozmst285_alg1_key(width,broken,2);});
      result.test_sz_eq("failure consumed one request",broken.calls,1);
      for(size_t bad:{size_t(0),size-1,size+1})result.test_throws("wrong length",[&]{inspect_ozmst285_alg1_key(std::vector<uint8_t>(bad),width);});
      Replay unused({});
      for(size_t limit:{size_t(0),size_t(65537)})result.test_throws("bad bound",[&]{generate_ozmst285_alg1_key(width,unused,limit);});
      result.test_sz_eq("validation before entropy",unused.calls,0);
#if defined(BOTAN_HAS_SYSTEM_RNG)
      const auto fresh=generate_ozmst285_alg1_key(width,Botan::system_rng(),65536);
      result.test_is_true("fresh key valid",inspect_ozmst285_alg1_key(fresh.key,width).functional_valid());
#endif
   }
   const auto bad=static_cast<Width>(0);Replay unused({});
   result.test_throws("invalid width inspect",[&]{inspect_ozmst285_alg1_key(std::vector<uint8_t>(16),bad);});
   result.test_throws("invalid width generate",[&]{generate_ozmst285_alg1_key(bad,unused,1);});
   return result;
}
BOTAN_REGISTER_TEST_FN("hash","ozmst285_alg1_key",functional_key_tests);
}
}
#endif
