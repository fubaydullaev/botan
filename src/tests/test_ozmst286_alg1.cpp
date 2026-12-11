/* Published/derived explicit integer cases; Botan Simplified BSD License. */
#include "tests.h"
#if defined(BOTAN_HAS_OZMST286_ALG1)
#include <botan/internal/ozmst286_alg1.h>
#include <algorithm>
#include <sstream>
namespace Botan_Tests {
namespace {
using Botan::BigInt;
using Algorithm = Botan::OZMST286_Alg1;
BigInt number(const std::string& value) {
   if(value.empty() || value.find_first_not_of("0123456789abcdefABCDEF")!=std::string::npos) {
      throw Botan::Invalid_Argument("Malformed OZMST integer test fixture");
   }
   return BigInt::from_string("0x"+value);
}
Test::Result ozmst286_alg1_tests() {
   Test::Result result("OZMST286 algorithm 1 explicit integers");
   std::istringstream input(Test::read_data_file("pubkey/ozmst286-alg1.vec"));
   std::string line;
   std::unique_ptr<Algorithm> algorithm;
   BigInt p,q;
   size_t count=0;
   while(std::getline(input,line)) {
      if(!line.empty() && line.back()=='\r') { line.pop_back(); }
      if(!line.empty() && line[0]=='#') { continue; }
      std::vector<std::string> fields;
      std::istringstream record(line); std::string field;
      while(std::getline(record,field,'|')) { fields.push_back(field); }
      if(fields.size()==5 && fields[0]=="D" && !algorithm && count==0) {
         p=number(fields[1]); q=number(fields[2]);
         algorithm=std::make_unique<Algorithm>(p,q,number(fields[3]),number(fields[4]));
         continue;
      }
      if(fields.size()!=11 || fields[0]!="V" || !algorithm) {
         throw Botan::Invalid_Argument("Malformed OZMST algorithm 1 corpus record");
      }
      const auto m=number(fields[1]),x=number(fields[2]),u=number(fields[3]),k=number(fields[4]);
      const auto control=fields[5]=="-"?std::optional<BigInt>{}:number(fields[5]);
      if((fields[10]=="-")!=(!control)) { throw Botan::Invalid_Argument("Mismatched session fixture"); }
      const std::array<BigInt,2> pub={number(fields[6]),number(fields[7])};
      std::vector<BigInt> expected={number(fields[8]),number(fields[9])};
      if(control) { expected.push_back(number(fields[10])); }
      result.test_is_true("reference public key",algorithm->public_key(x,u)==pub);
      result.test_is_true("reference signature",algorithm->sign_with_nonce(m,x,u,k,control)==expected);
      result.test_is_true("reference verifies",algorithm->verify(m,pub,expected,control));
      result.test_is_false("changed digest",algorithm->verify(m+1,pub,expected,control));
      auto altered=expected; altered[1]+=1;
      result.test_is_false("changed signature",algorithm->verify(m,pub,altered,control));
      if(control) {
         altered=expected; altered[2]+=1;
         result.test_is_false("changed session",algorithm->verify(m,pub,altered,control));
      }
      result.test_is_false("truncated signature",algorithm->verify(m,pub,std::span<const BigInt>(expected.data(),1),control));
      result.test_is_false("truncated public key",algorithm->verify(m,std::span<const BigInt>(pub.data(),1),expected,control));
      altered=expected;altered[0]+=p;
      result.test_is_false("noncanonical r",algorithm->verify(m,pub,altered,control));
      altered=expected;altered[1]+=q;
      result.test_is_false("noncanonical s",algorithm->verify(m,pub,altered,control));
      ++count;
   }
   result.test_sz_eq("required corpus cases",count,40);
   // Tiny arithmetic-only domain, never security parameters.
   Algorithm tiny(BigInt(23),BigInt(11),BigInt(2),BigInt(4));
   const int retry_cases[5][5]={{0,2,1,3,3},{0,2,1,9,3},{0,5,1,1,2},{4,2,1,1,2},{0,2,22,1,1}};
   for(const auto& row:retry_cases) {
      const BigInt m(row[0]),x(row[1]),k(row[2]),control(row[3]),accepted(row[4]);
      result.test_throws<Algorithm::Retry_Nonce>("explicit nonce requires retry",[&] {
         tiny.sign_with_nonce(m,x,BigInt(1),k,control);
      });
      size_t calls=0;
      const auto sig=tiny.sign_digest(m,x,BigInt(1),[&](const BigInt&) { ++calls; return k; },control,10);
      result.test_is_true("exact equation retry or wrap",sig==tiny.sign_with_nonce(m,x,BigInt(1),accepted,control));
      result.test_sz_eq("no rehash on equation retry",calls,1);
      result.test_is_true("derived retry verifies",tiny.verify(m,tiny.public_key(x,BigInt(1)),sig,control));
   }
   size_t calls=0;
   const auto sig=tiny.sign_digest(BigInt(0),BigInt(2),BigInt(1),[&](const BigInt& value) {
      result.test_is_true("unreduced exact hash input",value==BigInt(2+2*calls));
      return calls++==0?BigInt(0):BigInt(1);
   },BigInt(1),3);
   result.test_sz_eq("zero hash increments c by two",calls,2);
   result.test_is_true("zero-retry signature",tiny.verify(BigInt(0),tiny.public_key(BigInt(2),BigInt(1)),sig,BigInt(1)));
   result.test_throws("zero hash bound",[&] {
      tiny.sign_digest(BigInt(0),BigInt(2),BigInt(1),[](const BigInt&) { return BigInt(0); },std::nullopt,2);
   });
   result.test_throws("equation retry bound",[&] {
      tiny.sign_digest(BigInt(0),BigInt(2),BigInt(1),[](const BigInt&) { return BigInt(1); },BigInt(3),1);
   });
   result.test_throws("empty callback",[&] { tiny.sign_digest(BigInt(0),BigInt(2),BigInt(1),{}); });
   result.test_throws("oversize hash",[&] {
      tiny.sign_digest(BigInt(0),BigInt(2),BigInt(1),[](const BigInt&) { return BigInt(1)<<256; });
   });
   result.test_throws("negative hash",[&] {
      tiny.sign_digest(BigInt(0),BigInt(2),BigInt(1),[](const BigInt&) { return -BigInt(1); });
   });
   result.test_throws("callback error propagates",[&] {
      tiny.sign_digest(BigInt(0),BigInt(2),BigInt(1),[](const BigInt&) -> BigInt { throw Botan::Invalid_State("hash failure"); });
   });
   result.test_throws("control zero",[&] { tiny.sign_with_nonce(BigInt(0),BigInt(2),BigInt(1),BigInt(1),BigInt(0)); });
   result.test_throws("nonce zero",[&] { tiny.sign_with_nonce(BigInt(0),BigInt(2),BigInt(1),BigInt(0)); });
   result.test_throws("nonce p",[&] { tiny.sign_with_nonce(BigInt(0),BigInt(2),BigInt(1),BigInt(23)); });
   result.test_throws("bad private x",[&] { tiny.public_key(BigInt(1),BigInt(1)); });
   result.test_throws("bad generator",[] { Algorithm bad(BigInt(23),BigInt(11),BigInt(2),BigInt(3)); });
   result.test_throws("bad parameter",[] { Algorithm bad(BigInt(23),BigInt(11),BigInt(0),BigInt(4)); });
   result.test_throws("invalid divisor",[] { Algorithm bad(BigInt(23),BigInt(13),BigInt(2),BigInt(4)); });
   const auto pub=tiny.public_key(BigInt(2),BigInt(1));
   auto invalid=sig;invalid[0]=BigInt(0);
   result.test_is_false("r zero",tiny.verify(BigInt(0),pub,invalid,BigInt(1)));
   invalid=sig;invalid[1]=BigInt(0);
   result.test_is_false("s zero",tiny.verify(BigInt(0),pub,invalid,BigInt(1)));
   result.test_is_false("invalid control",tiny.verify(BigInt(0),pub,sig,BigInt(0)));
   result.test_is_false("negative digest",tiny.verify(-BigInt(1),pub,sig,BigInt(1)));
   return result;
}
BOTAN_REGISTER_TEST_FN("pubkey","ozmst286_alg1",ozmst286_alg1_tests);
}  // namespace
}  // namespace Botan_Tests
#endif
