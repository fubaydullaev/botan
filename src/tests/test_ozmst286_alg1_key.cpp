/* Native PK operations and independent Java/EVP profile oracle.
* Botan is released under the Simplified BSD License (see license.txt)
*/
#include "tests.h"
#if defined(BOTAN_HAS_OZMST286_ALG1)
#include <botan/internal/ozmst286_alg1.h>
#include <botan/internal/ozmst285.h>
#include <botan/pubkey.h>
#include <botan/system_rng.h>
#include <botan/hex.h>
#include <sstream>
namespace Botan_Tests {
namespace {
using Botan::BigInt;
using Key = Botan::OZMST286_Alg1_PrivateKey;
using Public = Botan::OZMST286_Alg1_PublicKey;
using Encoding = Botan::OZMST286_Alg1_Nonce_Encoding;
BigInt integer(const std::string& text) {
   if(text.empty() || text.find_first_not_of("0123456789abcdefABCDEF")!=std::string::npos) {
      throw Botan::Invalid_Argument("Malformed BE oracle integer");
   }
   return BigInt::from_string("0x"+text);
}
std::vector<uint8_t> expected_signature(const std::vector<std::string>& f,size_t p,size_t q,bool session) {
   std::vector<uint8_t> result(p+q+(session?p:0));
   integer(f[8]).serialize_to(std::span(result).first(p));
   integer(f[9]).serialize_to(std::span(result).subspan(p,q));
   if(session) { integer(f[10]).serialize_to(std::span(result).last(p)); }
   return result;
}
Test::Result native_tests() {
   Test::Result result("OZMST286 algorithm 1 native BE keys/signatures");
   auto& rng=Botan::system_rng();
   Botan::Null_RNG no_rng;
   std::istringstream input(Test::read_data_file("pubkey/ozmst286-alg1-be-java.vec"));
   std::array<BigInt,4> domain;
   std::vector<uint8_t> table;
   size_t count=0;bool has_domain=false;
   std::string line;
   const auto raw=Botan::PK_Signature_Options().with_externally_computed_prehash("OZMST285-ALG2-EXPLICIT");
   while(std::getline(input,line)) {
      if(!line.empty() && line.back()=='\r') { line.pop_back(); }
      if(line.starts_with("# Explicit S-box: ")) { table=Botan::hex_decode(line.substr(18));continue; }
      if(line.starts_with("#")) { continue; }
      std::vector<std::string> f;std::istringstream record(line);std::string field;
      while(std::getline(record,field,'|')) { f.push_back(field); }
      if(f.size()==5 && f[0]=="D" && !has_domain) {
         for(size_t i=0;i<4;++i) { domain[i]=integer(f[i+1]); }
         has_domain=true;continue;
      }
      if(f.size()!=11 || f[0]!="V" || !has_domain || table.size()!=128 || ((f[5]=="-")!=(f[10]=="-"))) {
         throw Botan::Invalid_Argument("Malformed native BE oracle record");
      }
      const std::array<BigInt,2> secret={integer(f[2]),integer(f[3])};
      const auto control=f[5]=="-"?std::optional<BigInt>{}:integer(f[5]);
      Key key(domain,secret,table,control,Encoding::BE_Minimal,rng);
      auto pub=key.public_key();
      Botan::PK_Signer signer(key,rng,raw);
      Botan::PK_Verifier verifier(*pub,raw);
      std::array<uint8_t,32> digest{};integer(f[1]).serialize_to(digest);
      const auto expected=expected_signature(f,domain[0].bytes(),domain[1].bytes(),control.has_value());
      // These oracle cases have no nonce retries; retry branches are checked by the integer suite.
      const auto nonce_integer=integer(f[1])+(1+integer(f[1])*domain[2])*secret[0];
      const auto nonce_bytes=nonce_integer.serialize<Botan::secure_vector<uint8_t>>(std::max<size_t>(1,nonce_integer.bytes()));
      Botan::OZMST285_Alg2_Explicit nonce_hash(table);nonce_hash.update(nonce_bytes);
      result.test_is_true("native nonce profile hash",BigInt(nonce_hash.final_stdvec())==integer(f[4]));
      result.test_sz_eq("native signature size",signer.signature_length(),expected.size());
      const auto sig=signer.sign_message(digest,rng);
      result.test_bin_eq("native exact Java/EVP signature",sig,expected);
      result.test_is_true("native raw oracle verifies",verifier.verify_message(digest,expected));
      auto altered=expected;altered.at(altered.size()-1)^=1;
      result.test_is_false("native altered signature",verifier.verify_message(digest,altered));
      result.test_is_false("native truncated signature",verifier.verify_message(digest,std::span(expected).first(expected.size()-1)));
      result.test_is_false("native short prehash",verifier.verify_message(std::span(digest).first(31),expected));
      result.test_is_true("native verify prehash recovery",verifier.verify_message(digest,expected));
      result.test_throws("native oversized verification prehash",[&] { verifier.update(std::vector<uint8_t>(33)); });
      result.test_is_true("native oversize verification recovery",verifier.verify_message(digest,expected));
      result.test_throws("native short signing prehash",[&] { signer.sign_message(std::span(digest).first(31),rng); });
      result.test_throws("native oversized signing prehash",[&] { signer.update(std::vector<uint8_t>(33)); });
      result.test_bin_eq("native signing prehash recovery",signer.sign_message(digest,rng),expected);
      Botan::PK_Signer messages(key,rng);
      Botan::PK_Verifier message_verify(*pub);
      const std::vector<uint8_t> message={'m','e','s','s','a','g','e',0,'b','y','t','e','s'};
      messages.update(std::span(message).first(7));messages.update(std::span(message).subspan(7));
      const auto message_sig=messages.signature(rng);
      result.test_is_true("native streamed message",message_verify.verify_message(message,message_sig));
      Botan::OZMST285_Alg2_Explicit hash(table);hash.update(message);
      result.test_is_true("native message/raw interop",verifier.verify_message(hash.final_stdvec(),message_sig));
      result.test_bin_eq("native deterministic message reuse",messages.sign_message(message,rng),message_sig);
      result.test_is_true("native empty message reuse",message_verify.verify_message({},messages.signature(rng)));
      const auto raw_public=pub->raw_public_key_bits();
      result.test_sz_eq("public transport excludes domain",raw_public.size(),2*domain[0].bytes());
      result.test_is_true("raw public y",BigInt(std::span(raw_public).first(domain[0].bytes()))==integer(f[6]));
      result.test_is_true("raw public z",BigInt(std::span(raw_public).last(domain[0].bytes()))==integer(f[7]));
      const auto raw_private=key.raw_private_key_bits();
      result.test_sz_eq("private transport size",raw_private.size(),2*domain[1].bytes());
      result.test_is_true("raw private x/u",BigInt(std::span(raw_private).first(domain[1].bytes()))==secret[0]
         && BigInt(std::span(raw_private).last(domain[1].bytes()))==secret[1]);
      if(count==0) {
         result.test_is_true("validated native key",key.check_key(rng,true) && pub->check_key(rng,false));
         result.test_sz_eq("no asserted security strength",key.estimated_strength(),0);
         result.test_is_true("native operation support",key.supports_operation(Botan::PublicKeyOperation::Signature));
         result.test_bin_eq("deterministic signing does not request RNG",signer.sign_message(digest,no_rng),expected);
         Botan::PK_Signer deterministic(key,rng,Botan::PK_Signature_Options().with_deterministic_signature());
         result.test_bin_eq("always deterministic option",deterministic.sign_message(message,rng),message_sig);
         for(const auto& options : {Botan::PK_Signature_Options().with_hash("SHA-256"),
               Botan::PK_Signature_Options().with_context("unexpected"),
               Botan::PK_Signature_Options().with_padding("unexpected"),
               Botan::PK_Signature_Options().with_salt_size(16),
               Botan::PK_Signature_Options().with_prehash(),
               Botan::PK_Signature_Options().with_der_encoded_signature(),
               Botan::PK_Signature_Options().with_provider("missing"),
               Botan::PK_Signature_Options().with_externally_computed_prehash("SHA-256")}) {
            result.test_throws("unsupported native signing option",[&] { Botan::PK_Signer reject(key,rng,options); });
            result.test_throws("unsupported native verification option",[&] { Botan::PK_Verifier reject(*pub,options); });
         }
         result.test_throws("no ASN.1 identifier",[&] { key.algorithm_identifier(); });
         result.test_throws("no SPKI encoding",[&] { key.public_key_bits(); });
         result.test_throws("no PKCS8 encoding",[&] { key.private_key_bits(); });
         auto owned_table=table;
         Key owns(domain,secret,owned_table,control,Encoding::BE_Minimal,rng);
         owned_table[0]=16;
         Botan::PK_Signer owned_signer(owns,rng,raw);
         result.test_bin_eq("native key owns table",owned_signer.sign_message(digest,rng),expected);
         auto surviving=[&] {
            Key temporary(domain,secret,table,control,Encoding::BE_Minimal,rng);
            return std::make_unique<Botan::PK_Signer>(temporary,rng,raw);
         }();
         result.test_bin_eq("operation outlives key",surviving->sign_message(digest,rng),expected);
         auto bad_public=std::array<BigInt,2>{BigInt(0),integer(f[7])};
         result.test_throws("identity public key",[&] { Public bad(domain,bad_public,table,control,Encoding::BE_Minimal,rng); });
         result.test_throws("bad nonce encoding",[&] { Key bad(domain,secret,table,control,static_cast<Encoding>(99),rng); });
         result.test_throws("bad S-box",[&] { Key bad(domain,secret,owned_table,control,Encoding::BE_Minimal,rng); });
         result.test_throws("zero control",[&] { Key bad(domain,secret,table,BigInt(0),Encoding::BE_Minimal,rng); });
         result.test_throws("bad private x",[&] { Key bad(domain,{BigInt(1),secret[1]},table,control,Encoding::BE_Minimal,rng); });
         auto bad_domain=domain;bad_domain[0]<<=4096;
         result.test_throws("domain resource bound",[&] { Key bad(bad_domain,secret,table,control,Encoding::BE_Minimal,rng); });
         Key generated(rng,domain,table,control,Encoding::BE_Minimal,true);
         const auto values=generated.raw_private_key_bits();
         result.test_is_true("public-generator key generation",generated.check_key(rng,true)
            && BigInt(std::span(values).last(domain[1].bytes()))==1);
         Key private_generator(rng,domain,table,control,Encoding::BE_Minimal,false);
         const auto private_values=private_generator.raw_private_key_bits();
         result.test_is_true("private-generator key generation",private_generator.check_key(rng,true)
            && BigInt(std::span(private_values).last(domain[1].bytes()))>1);
         auto closed_another=private_generator.generate_another(rng);
         const auto closed_values=closed_another->raw_private_key_bits();
         result.test_is_true("generate another retains private-generator mode",closed_another->check_key(rng,true)
            && BigInt(std::span(closed_values).last(domain[1].bytes()))>1);
         auto another=pub->generate_another(rng);
         result.test_is_true("generate another",another->check_key(rng,true));
         result.test_is_true("fresh generated key",another->raw_public_key_bits()!=pub->raw_public_key_bits());
         result.test_throws("generation RNG failure",[&] { Key failed(no_rng,domain,table,control,Encoding::BE_Minimal,true); });
      }
      ++count;
   }
   result.test_sz_eq("required native oracle cases",count,40);
   return result;
}
BOTAN_REGISTER_TEST_FN("pubkey","ozmst286_alg1_key",native_tests);
}  // namespace
}  // namespace Botan_Tests
#endif
