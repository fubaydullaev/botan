/* Botan is released under the Simplified BSD License (see license.txt) */
#include "tests.h"
#if defined(BOTAN_HAS_OZMST286_ALG1)
#include <botan/internal/ozmst286_alg1_generate.h>
#include <botan/internal/ozmst286_alg1.h>
#include <botan/pubkey.h>
#include <botan/system_rng.h>
#include <botan/numthry.h>
#include <botan/hex.h>
#include <algorithm>
#include <sstream>
namespace Botan_Tests {
namespace {
using Botan::BigInt;
using Config=Botan::OZMST286_Alg1_Generation_Config;
using Policy=Botan::OZMST286_Alg1_Module_Policy;
using Domain=Botan::OZMST286_Alg1_Generated_Domain;
using Limit=Botan::OZMST286_Alg1_Generation_Limit;
using Cancelled=Botan::OZMST286_Alg1_Generation_Cancelled;
using Botan::generate_ozmst286_alg1_domain;
BigInt number(const std::string& text) {
   if(text.empty() || text.find_first_not_of("0123456789abcdefABCDEF")!=std::string::npos) {
      throw Botan::Invalid_Argument("Malformed domain entropy integer");
   }
   return BigInt::from_string("0x"+text);
}
size_t decimal(const std::string& text) {
   if(text.empty() || text.size()>7 || text.find_first_not_of("0123456789")!=std::string::npos) {
      throw Botan::Invalid_Argument("Malformed domain entropy count");
   }
   const auto value=std::stoull(text);
   if(value>4194304) { throw Botan::Invalid_Argument("Domain entropy count too large"); }
   return static_cast<size_t>(value);
}
struct Trace {
   Config config;
   size_t candidates=0,draws=0;
   std::array<BigInt,6> expected;
   std::vector<std::array<BigInt,2>> entropy;
};
Trace trace(const std::string& size) {
   Trace t;bool configured=false,domain=false;
   std::istringstream input(Test::read_data_file("pubkey/ozmst286-domain-entropy-"+size+".vec"));std::string line;
   while(std::getline(input,line)) {
      if(!line.empty() && line.back()=='\r') { line.pop_back(); }
      if(line.starts_with("#")) { continue; }
      std::vector<std::string> f;std::istringstream row(line);std::string field;
      while(std::getline(row,field,'|')) { f.push_back(field); }
      if(f.size()==6 && f[0]=="C" && !configured && !domain) {
         t.config.p_bits=decimal(f[1]);t.config.q_bits=decimal(f[2]);
         if(f[3]=="software-hybrid-hardware") { t.config.module_policy=Policy::SoftwareHybridHardware; }
         else if(f[3]=="special-hardware") { t.config.module_policy=Policy::SpecialHardware; }
         else { throw Botan::Invalid_Argument("Invalid domain entropy policy"); }
         t.config.max_candidates=65536;t.config.max_modulus_candidates=2048;t.config.max_random_draws=1048576;
         t.candidates=decimal(f[4]);t.draws=decimal(f[5]);configured=true;continue;
      }
      if(f.size()==7 && f[0]=="D" && configured && !domain) {
         for(size_t i=0;i<6;++i) { t.expected[i]=number(f[i+1]); }
         domain=true;continue;
      }
      if(f.size()!=3 || f[0]!="E" || !domain || t.entropy.size()>=1024) { throw Botan::Invalid_Argument("Malformed domain entropy record"); }
      auto upper=number(f[1]),value=number(f[2]);
      if(upper<=0 || value>=upper) { throw Botan::Invalid_Argument("Domain entropy value outside interval"); }
      t.entropy.push_back({std::move(upper),std::move(value)});
   }
   if(!configured || !domain || t.entropy.size()!=t.draws) { throw Botan::Invalid_Argument("Incomplete domain entropy trace"); }
   return t;
}
class Replay final : public Botan::RandomNumberGenerator {
   public:
      explicit Replay(const Trace& trace,bool inject=false) : m_trace(trace),m_inject(inject) {}
      bool accepts_input() const override { return false; }
      bool is_seeded() const override { return true; }
      void clear() override {}
      std::string name() const override { return "OZMST controlled TEST entropy"; }
      size_t position=0,calls=0;
   private:
      void fill_bytes_with_input(std::span<uint8_t> out,std::span<const uint8_t>) override {
         ++calls;std::fill(out.begin(),out.end(),127);
         if(position>=m_trace.entropy.size()) { throw Botan::Invalid_State("Extra domain entropy request"); }
         const auto& row=m_trace.entropy[position];
         if(out.size()!=std::max<size_t>(1,((row[0]-1).bits()+7)/8)) { throw Botan::Invalid_State("Domain entropy width mismatch"); }
         if(m_inject && !m_injected && position==2) { row[0].serialize_to(out);m_injected=true; }
         else { row[1].serialize_to(out);++position; }
      }
      const Trace& m_trace;
      bool m_inject,m_injected=false;
};
class Failure final : public Botan::RandomNumberGenerator {
   public:
      class Error final : public Botan::Invalid_State { public: Error() : Invalid_State("RNG failed after writing") {} };
      bool accepts_input() const override { return false; }
      bool is_seeded() const override { return true; }
      void clear() override {}
      std::string name() const override { return "OZMST failing TEST RNG"; }
      size_t calls=0;
   private:
      void fill_bytes_with_input(std::span<uint8_t> out,std::span<const uint8_t>) override {
         ++calls;std::fill(out.begin(),out.end(),127);throw Error();
      }
};
class Zero final : public Botan::RandomNumberGenerator {
   public:
      bool accepts_input() const override { return false; }
      bool is_seeded() const override { return true; }
      void clear() override {}
      std::string name() const override { return "OZMST zero TEST entropy"; }
      size_t calls=0;
   private:
      void fill_bytes_with_input(std::span<uint8_t> out,std::span<const uint8_t>) override {
         ++calls;std::fill(out.begin(),out.end(),0);
      }
};
void matches(Test::Result& result,const Trace& t,const Domain& d,size_t extra) {
   for(size_t i=0;i<4;++i) { result.test_bn_eq("reference domain value",d.domain[i],t.expected[i]); }
   result.test_bn_eq("reference h",d.h,t.expected[4]);result.test_bn_eq("reference cofactor",d.cofactor,t.expected[5]);
   result.test_sz_eq("candidate count",d.candidates,t.candidates);result.test_sz_eq("physical RNG count",d.random_draws,t.draws+extra);
   result.test_is_true("explicit module policy",d.module_policy==t.config.module_policy);
}
Test::Result generation_tests() {
   Test::Result result("OZMST286 algorithm 1 numerical domain generation");
   for(const auto& size:{"1024-256","256-255"}) {
      auto t=trace(size);Replay replay(t);auto d=generate_ozmst286_alg1_domain(t.config,replay);
      matches(result,t,d,0);result.test_sz_eq("complete entropy use",replay.position,t.draws);
      Replay injected(t,true);matches(result,t,generate_ozmst286_alg1_domain(t.config,injected),1);
      auto limited=t.config;limited.max_random_draws=t.draws;Replay exhausted(t,true);
      result.test_throws<Limit>("raw rejection exhausts physical budget","Domain random draw bound exhausted",[&] {
         generate_ozmst286_alg1_domain(limited,exhausted);
      });
      Replay cancelled(t);
      result.test_throws<Cancelled>("cancel before RNG",[&] {
         generate_ozmst286_alg1_domain(t.config,cancelled,[](size_t,size_t) { return false; });
      });result.test_sz_eq("no entropy on early cancellation",cancelled.calls,0);
      result.test_throws<Cancelled>("cancel completed staged domain",[&] {
         generate_ozmst286_alg1_domain(t.config,cancelled,[&](size_t,size_t draws) { return draws!=t.draws; });
      });result.test_sz_eq("final cancellation entropy",cancelled.calls,t.draws);
      const auto saved=t.config;Replay snapshot(t);
      auto owned=generate_ozmst286_alg1_domain(t.config,snapshot,[&](size_t,size_t) {
         t.config.p_bits=1;t.config.max_candidates=0;return true;
      });t.config=saved;matches(result,t,owned,0);
   }
   Config c={1024,256,Policy::SoftwareHybridHardware,3,1,100};Zero zero;
   result.test_throws<Limit>("candidate budget","Domain candidate bound exhausted",[&] { generate_ozmst286_alg1_domain(c,zero); });
   result.test_sz_eq("candidate entropy count",zero.calls,3);c.max_candidates=100;c.max_random_draws=1;
   result.test_throws<Limit>("draw budget","Domain random draw bound exhausted",[&] { generate_ozmst286_alg1_domain(c,zero); });
   result.test_sz_eq("raw entropy count",zero.calls,4);
   c.max_candidates=65536;c.max_modulus_candidates=2048;c.max_random_draws=1048576;
   Failure failure;result.test_throws<Failure::Error>("populated-buffer RNG exception propagates",[&] { generate_ozmst286_alg1_domain(c,failure); });
   result.test_sz_eq("no RNG fallback",failure.calls,1);
   for(size_t i=0;i<9;++i) {
      auto invalid=c;
      if(i==0) { invalid.p_bits=1023; } else if(i==1) { invalid.q_bits=254; } else if(i==2) { invalid.p_bits=4097; }
      else if(i==3) { invalid.module_policy=static_cast<Policy>(0); } else if(i==4) { invalid.max_candidates=0; }
      else if(i==5) { invalid.max_modulus_candidates=65537; } else if(i==6) { invalid.max_random_draws=4194305; }
      else if(i==7) { invalid.module_policy=Policy::SpecialHardware;invalid.p_bits=256;invalid.q_bits=256; }
      else { invalid=Config{}; }
      result.test_throws<Botan::Invalid_Argument>("invalid config before entropy",[&] { generate_ozmst286_alg1_domain(invalid,failure); });
   }
   result.test_sz_eq("invalid config uses no RNG",failure.calls,1);
   auto& rng=Botan::system_rng();auto fresh=generate_ozmst286_alg1_domain(c,rng);auto another=generate_ozmst286_alg1_domain(c,rng);
   result.test_is_true("fresh system-RNG domains",fresh.domain[0]!=another.domain[0] || fresh.domain[1]!=another.domain[1]);
   result.test_sz_eq("software modulus bits",fresh.domain[0].bits(),1024);result.test_sz_eq("order bits",fresh.domain[1].bits(),256);
   result.test_is_true("independent prime checks",Botan::is_prime(fresh.domain[0],rng,128) && Botan::is_prime(fresh.domain[1],rng,128));
   std::vector<uint8_t> table;
   std::istringstream oracle(Test::read_data_file("pubkey/ozmst286-alg1-be-java.vec"));std::string line;
   while(std::getline(oracle,line)) { if(line.starts_with("# Explicit S-box: ")) { if(!line.empty() && line.back()=='\r') { line.pop_back(); }table=Botan::hex_decode(line.substr(18));break; } }
   if(table.size()!=128) { throw Botan::Invalid_Argument("Required explicit S-box oracle missing"); }
   for(bool public_generator:{true,false}) {
      for(const auto& control:std::array<std::optional<BigInt>,2>{std::nullopt,BigInt(3)}) {
         Botan::OZMST286_Alg1_PrivateKey key(rng,fresh.domain,table,control,Botan::OZMST286_Alg1_Nonce_Encoding::BE_Minimal,public_generator);
         result.test_is_true("generated domain native key",key.check_key(rng,true));auto pub=key.public_key();
         Botan::PK_Signer signer(key,rng,Botan::PK_Signature_Options());Botan::PK_Verifier verifier(*pub,Botan::PK_Signature_Options());
         std::vector<uint8_t> message={1,2,3,0,5,6};const auto sig=signer.sign_message(message,rng);
         result.test_is_true("generated domain message verifies",verifier.verify_message(message,sig));
         message[0]^=1;result.test_is_false("changed generated-domain message",verifier.verify_message(message,sig));
      }
   }
   return result;
}
BOTAN_REGISTER_TEST_FN("pubkey","ozmst286_alg1_generate",generation_tests);
}  // namespace
}  // namespace Botan_Tests
#endif
