/* Annex B verification plus derived negative/state/interoperability fixtures.
* Botan is released under the Simplified BSD License (see license.txt)
*/
#include "tests.h"
#if defined(BOTAN_HAS_OZMST286_ALG2)
#include <botan/hex.h>
#include <botan/exceptn.h>
#include <botan/system_rng.h>
#include <botan/pubkey.h>
#include <botan/ec_apoint.h>
#include <botan/ec_scalar.h>
#include <botan/internal/ozmst286_alg2.h>
#if defined(BOTAN_HAS_PCURVES_GENERIC)
#include <botan/internal/pcurves.h>
#endif
#include <botan/internal/ozmst285.h>
#include <algorithm>
#include <array>
namespace Botan_Tests {
namespace {
Test::Result ozmst286_alg2_tests() {
   Test::Result result("OZMST286 algorithm 2 explicit signatures");
   auto& rng = Botan::system_rng();
   const Botan::BigInt p("0x8000000000000000000000000000000000000000000000000000000000000431");
   const Botan::BigInt q("0x8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3");
   const Botan::BigInt b("0x5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E");
   const Botan::BigInt gy("0x8E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8");
   // Exact supplied Annex B parameters; this does not assign a production OID.
   const Botan::EC_Group group(p,Botan::BigInt(7),b,Botan::BigInt(2),gy,q,Botan::BigInt(1));
#if defined(BOTAN_HAS_PCURVES_GENERIC)
   result.test_is_true("Annex B uses modern generic backend", group.engine() == Botan::EC_Group_Engine::Generic);
#endif
   Botan::OZMST286_Alg2 algorithm(group,rng);
   const auto key = Botan::hex_decode("7a929ade789bb9be10ed359dd39a72c11b60961f49397eee1d19ce9891ec3b28");
   const auto expected_public = Botan::hex_decode("047f2b49e270db6d90d8595bec458b50c58585ba1d4e9b788f6689dbd8e56fd80b26f1b489d6701dd185c8413a977b3cbbaf64d1c593d26627dffb101a87ff77da");
   const auto public_key = algorithm.public_key(key,rng);
   result.test_bin_eq("Annex B public point", public_key, expected_public);
   const auto affine = Botan::EC_AffinePoint::deserialize_uncompressed(group,public_key);
   result.test_is_true("Annex B public point decodes", affine.has_value());
   if(affine) {
      auto compressed = affine->serialize_compressed<std::vector<uint8_t>>();
      const auto decoded = Botan::EC_AffinePoint::deserialize_compressed(group,compressed);
      result.test_is_true("Annex B compressed public point", decoded && *decoded == *affine);
      compressed[0] ^= 1;
      const auto opposite = Botan::EC_AffinePoint::deserialize_compressed(group,compressed);
      result.test_is_true("Annex B opposite compressed parity", opposite && *opposite != *affine);
      if(opposite) {
         const Botan::BigInt y{std::span<const uint8_t>(public_key).subspan(33,32)};
         const auto negative = Botan::EC_AffinePoint::from_bigint_xy(group,
            Botan::BigInt{std::span<const uint8_t>(public_key).subspan(1,32)}, p - y);
         result.test_is_true("Annex B compressed negation", negative && *opposite == *negative);
      }
      std::vector<uint8_t> invalid(33,0);
      invalid[0] = 2;
      invalid.back() = 0; // Independent Euler-criterion nonresidue witness.
      result.test_is_true("Annex B compressed nonresidue rejected",
         !Botan::EC_AffinePoint::deserialize_compressed(group,invalid));
   }

   auto digest = Botan::hex_decode("2dfbc1b372d89a1188c09c52e0eec61fce52032ab1022e8e67ece6672b043ee5");
   std::reverse(digest.begin(),digest.end());
   const auto published = Botan::hex_decode("41aa28d2f1ab148280cd9ed56feda41974053554a42767b83ad043fd39dc049301456c64ba4642a1653c235a98a60249bcd6d3f746b631df928014f6c5bf9c40");
   result.test_is_true("Annex B signature", algorithm.verify_digest(public_key,digest,published));
   const auto signature = algorithm.sign_digest(key,digest,rng);
   result.test_sz_eq("raw signature size", signature.size(),64);
   result.test_is_true("sign/verify", algorithm.verify_digest(public_key,digest,signature));
   auto altered = signature; altered[0] ^= 1;
   result.test_is_true("altered signature", !algorithm.verify_digest(public_key,digest,altered));
   altered = signature; std::fill_n(altered.begin(),32,0);
   result.test_is_true("zero r", !algorithm.verify_digest(public_key,digest,altered));
   result.test_is_true("short signature", !algorithm.verify_digest(public_key,digest,std::span(signature).first(63)));
   result.test_is_true("short digest", !algorithm.verify_digest(public_key,std::span(digest).first(31),signature));
   altered = public_key; altered[0] = 2;
   result.test_is_true("wrong public encoding", !algorithm.verify_digest(altered,digest,signature));
   altered[0] = 4;
   std::fill(altered.begin()+1,altered.end(),255);
   result.test_is_true("off-curve point", !algorithm.verify_digest(altered,digest,signature));
   const std::vector<uint8_t> zero(32,0);
   auto one = zero; one[0] = 1;
   const auto zero_signature = algorithm.sign_digest(key,zero,rng);
   result.test_is_true("zero digest", algorithm.verify_digest(public_key,zero,zero_signature));
   result.test_is_true("zero maps to scalar one", algorithm.verify_digest(public_key,one,zero_signature));
   auto order_le = Botan::hex_decode("8000000000000000000000000000000150fe8a1892976154c59cfc193accf5b3");
   auto order_signature = signature;
   std::copy(order_le.begin(),order_le.end(),order_signature.begin()+32);
   result.test_is_true("s equal to group order", !algorithm.verify_digest(public_key,digest,order_signature));
   result.test_throws<Botan::Invalid_Argument>("private scalar equal to order", [&] { algorithm.sign_digest(order_le,digest,rng); });
   std::reverse(order_le.begin(),order_le.end());
   result.test_is_true("order digest maps to one", algorithm.verify_digest(public_key,order_le,zero_signature));
   result.test_throws<Botan::Invalid_Argument>("zero private key", [&] { algorithm.sign_digest(zero,digest,rng); });
   result.test_throws<Botan::Invalid_Argument>("private key range", [&] { algorithm.sign_digest(std::vector<uint8_t>(32,255),digest,rng); });
   result.test_throws<Botan::Invalid_Argument>("wrong digest size", [&] { algorithm.sign_digest(key,std::vector<uint8_t>(31),rng); });
   Botan::Null_RNG fail;
   result.test_throws("failed randomness", [&] { algorithm.sign_digest(key,digest,fail); });
   std::vector<uint8_t> table(128);
   Botan::GOST_28147_89_Params preset("R3411_94_TestParam");
   for(size_t r=0;r<8;++r) for(size_t c=0;c<16;++c) { table[16*r+c] = preset.sbox_entry(r,c); }
   const std::vector<uint8_t> message = {'O','z','M','S','t'};
   const auto message_sig = algorithm.sign_message(key,message,table,rng);
   result.test_is_true("message sign/verify",algorithm.verify_message(public_key,message,table,message_sig));
   const auto empty_sig = algorithm.sign_message(key,{},table,rng);
   result.test_is_true("empty message",algorithm.verify_message(public_key,{},table,empty_sig));
   Botan::OZMST285_Alg2_Explicit hash(table); hash.update(message);
   result.test_is_true("message/prehash equivalence",algorithm.verify_digest(public_key,hash.final(),message_sig));
   Botan::OZMST286_Alg2_PrivateKey native(group,key,table,rng);
   auto native_public = native.public_key();
   result.test_bin_eq("native raw public export",native.raw_public_key_bits(),expected_public);
   result.test_bin_eq("native raw private export",native.raw_private_key_bits(),key);
   result.test_is_true("native private key check",native.check_key(rng,true));
   result.test_is_true("native public key check",native_public->check_key(rng,true));
   result.test_is_true("native signature capability",native.supports_operation(Botan::PublicKeyOperation::Signature));
   result.test_is_true("native rejects encryption capability",!native.supports_operation(Botan::PublicKeyOperation::Encryption));
   result.test_sz_eq("explicit parameters no strength claim",native.estimated_strength(),0);
   Botan::PK_Signer native_signer(native,rng);
   Botan::PK_Verifier native_verifier(*native_public);
   native_signer.update(std::span(message).first(2)); native_signer.update(std::span(message).subspan(2));
   const auto native_sig = native_signer.signature(rng);
   result.test_is_true("native streaming message signature",native_verifier.verify_message(message,native_sig));
   result.test_is_true("native to primitive",algorithm.verify_message(public_key,message,table,native_sig));
   result.test_is_true("primitive to native",native_verifier.verify_message(message,message_sig));
   result.test_is_true("native empty-message reuse",native_verifier.verify_message({},native_signer.signature(rng)));
   result.test_is_true("native malformed signature",!native_verifier.verify_message(message,std::span(native_sig).first(63)));
   result.test_is_true("native resets after invalid signature",native_verifier.verify_message(message,native_sig));
   const auto raw_options = Botan::PK_Signature_Options().with_externally_computed_prehash();
   Botan::PK_Signer raw_signer(native,rng,raw_options);
   Botan::PK_Verifier raw_verifier(*native_public,raw_options);
   result.test_is_true("native Annex B signature",raw_verifier.verify_message(digest,published));
   result.test_is_true("native fragmented prehash",[&] {
      raw_signer.update(std::span(digest).first(7)); raw_signer.update(std::span(digest).subspan(7));
      return raw_verifier.verify_message(digest,raw_signer.signature(rng));
   }());
   result.test_throws("native short prehash",[&] { raw_signer.sign_message(std::span(digest).first(31),rng); });
   result.test_is_true("native short prehash recovery",raw_verifier.verify_message(digest,raw_signer.sign_message(digest,rng)));
   result.test_throws("native oversized prehash",[&] { raw_signer.update(std::vector<uint8_t>(33)); });
   result.test_is_true("native oversized prehash recovery",raw_verifier.verify_message(digest,raw_signer.sign_message(digest,rng)));
   result.test_is_true("native short verification prehash",!raw_verifier.verify_message(std::span(digest).first(31),published));
   result.test_is_true("native verify prehash recovery",raw_verifier.verify_message(digest,published));
   result.test_throws("native signing RNG failure",[&] { raw_signer.sign_message(digest,fail); });
   result.test_is_true("native RNG failure resets message",raw_verifier.verify_message(digest,raw_signer.sign_message(digest,rng)));
   result.test_throws("native no public ASN.1 profile",[&] { native.algorithm_identifier(); });
   result.test_throws("native no public encoding profile",[&] { native.public_key_bits(); });
   result.test_throws("native no private encoding profile",[&] { native.private_key_bits(); });
   result.test_throws("native no signature ASN.1 profile",[&] { native_signer.algorithm_identifier(); });
   for(const auto& options : {Botan::PK_Signature_Options().with_hash("SHA-256"),
                              Botan::PK_Signature_Options().with_context("unexpected"),
                              Botan::PK_Signature_Options().with_padding("unexpected"),
                              Botan::PK_Signature_Options().with_salt_size(16),
                              Botan::PK_Signature_Options().with_prehash(),
                              Botan::PK_Signature_Options().with_der_encoded_signature()}) {
      result.test_throws("native rejects unsupported signing option",[&] { Botan::PK_Signer reject(native,rng,options); });
      result.test_throws("native rejects unsupported verification option",[&] { Botan::PK_Verifier reject(*native_public,options); });
   }
   result.test_throws("native rejects deterministic signing",[&] {
      Botan::PK_Signer reject(native,rng,Botan::PK_Signature_Options().with_deterministic_signature());
   });
   result.test_throws("native rejects incorrect named prehash",[&] {
      Botan::PK_Signer reject(native,rng,Botan::PK_Signature_Options().with_externally_computed_prehash("SHA-256"));
   });
   result.test_throws("native rejects unavailable provider",[&] {
      Botan::PK_Signer reject(native,rng,Botan::PK_Signature_Options().with_provider("missing"));
   });
   Botan::PK_Signer named_signer(native,rng,Botan::PK_Signature_Options().with_hash("OZMST285-ALG2-EXPLICIT"));
   result.test_is_true("native explicit digest option",native_verifier.verify_message(message,named_signer.sign_message(message,rng)));
   auto surviving_signer = [&] {
      Botan::OZMST286_Alg2_PrivateKey temporary(group,key,table,rng);
      return std::make_unique<Botan::PK_Signer>(temporary,rng);
   }();
   result.test_is_true("native operation outlives private key",native_verifier.verify_message(message,surviving_signer->sign_message(message,rng)));
   auto changed_table = table; std::swap(changed_table[0],changed_table[1]);
   Botan::OZMST286_Alg2_PublicKey other_table(group,public_key,changed_table,rng);
   Botan::PK_Verifier other_verifier(other_table);
   result.test_is_true("native S-box bound to operation",!other_verifier.verify_message(message,native_sig));
   auto fresh_key = native.generate_another(rng);
   result.test_is_true("native generated key check",fresh_key->check_key(rng,true));
   result.test_is_true("native generated key independent",fresh_key->raw_public_key_bits()!=public_key);
   Botan::PK_Signer fresh_signer(*fresh_key,rng);
   auto fresh_public = fresh_key->public_key(); Botan::PK_Verifier fresh_verifier(*fresh_public);
   result.test_is_true("native generated key usable",fresh_verifier.verify_message(message,fresh_signer.sign_message(message,rng)));
   result.test_throws("native rejects invalid public point",[&] {
      Botan::OZMST286_Alg2_PublicKey reject(group,std::vector<uint8_t>(65),table,rng);
   });
   result.test_throws("native rejects zero private scalar",[&] {
      Botan::OZMST286_Alg2_PrivateKey reject(group,zero,table,rng);
   });
   table[0] = 16;
   result.test_is_true("native key owns S-box",native_verifier.verify_message(message,native_signer.sign_message(message,rng)));
   result.test_throws<Botan::Invalid_Argument>("invalid message S-box", [&] { algorithm.sign_message(key,message,table,rng); });
   result.test_throws("reject wrong cofactor", [&] {
      Botan::EC_Group bad(p,Botan::BigInt(7),b,Botan::BigInt(2),gy,q,Botan::BigInt(2));
      Botan::OZMST286_Alg2 invalid(bad,rng);
   });
   return result;
}

Test::Result ozmst286_alg2_domain_tests() {
   Test::Result result("OZMST286 algorithm 2 domain admissibility");
   auto& rng = Botan::system_rng();
   // Derived mathematical fixtures, not official vectors or production OIDs.
   // Common LF corpus SHA-256: ffd78ec2e08976dee73f6ae55da00b9cb05349b926cdc2f4b29da14742862a49
   const char* domains[][9] = {
      { "ANNEX-B", "1", "8000000000000000000000000000000000000000000000000000000000000431", "0000000000000000000000000000000000000000000000000000000000000007", "5fbff498aa938ce739b8e022fbafef40563f6e6a3472fc2a514c0ce9dae23b7e", "8000000000000000000000000000000150fe8a1892976154c59cfc193accf5b3", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000002", "08e2a8a0e65147d4bd6316030e16d19c85c97f0a9ca267122b96abbcea7e8fc8" },
      { "COFACTOR4-TEST", "1", "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd97", "c2173f1513981673af4892c23035a27ce25e2013bf95aa33b22c656f277e7335", "295f9bae7428ed9ccc20e7c359a9d41a22fccd9108e17bf7ba9337a6f8ae9513", "400000000000000000000000000000000fd8cddfc87b6635c115af556c360c67", "0000000000000000000000000000000000000000000000000000000000000004", "91e38443a5e82c0d880923425712b2bb658b9196932e02c78b2582fe742daa28", "32879423ab1a0375895786c4bb46e9565fde0b5344766740af268adb32322e5c" },
      { "FIELD255-TEST", "0", "63000000000000000000000000014fb23000000000000000000000011c934985", "1e1f58d0fac687d6343eb1a1f58d75d09397829cbc14e5e0a72f0539cec00cdc", "3514e5e0a72f05397829cbc14e5ebe711d0fac687d6343eb1a1f58d1935bcbbf", "63000000000000000000000000014fb23000000000000000000000011c93497f", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000004", "0ce0ae9a7c1f59c445a5241dc67a815be0993eb61e0950e9816f709c4c8cddae" },
      { "ANOMALOUS-TEST", "0", "b0000000000000000000000000000b5ac00000000000000000000000002ee1b3", "0cbc14e5e0a72f05397829cbc14e5edcc5397829cbc14e5e0a72f0539786011f", "087d6343eb1a1f58d0fac687d6343f3dd8d0fac687d6343eb1a1f58d0faeab6a", "b0000000000000000000000000000b5ac00000000000000000000000002ee1b3", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000003", "30a85def3dc4614f1f05beb2d35a89932b9032f2c288d3b4d3f75bbbd32a9472" },
      { "EMBEDDING2-TEST", "0", "c0000000000000000000000000000000000000000000000000000000000272e9", "c0000000000000000000000000000000000000000000000000000000000272c6", "c000000000000000000000000000000000000000000000000000000000027287", "6000000000000000000000000000000000000000000000000000000000013975", "0000000000000000000000000000000000000000000000000000000000000002", "92b333333333333333333333333333333333333333333333333333333335122e", "7322051614d6c338412500f2dba46d95c17a6e7ef477397ea4f0f5431b17e1ee" },
      { "J1728-TEST", "0", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffde7d", "0000000000000000000000000000000000000000000000000000000000000002", "0000000000000000000000000000000000000000000000000000000000000000", "7fffffffffffffffffffffffffffffffd475630c91f77dee07dc1f8a02048a8d", "0000000000000000000000000000000000000000000000000000000000000002", "df07c1f07c1f07c1f07c1f07c1f07c1f07c1f07c1f07c1f07c1f07c1f07c01d6", "3cc0e52200481ffc0269a50d49e5f6b523a21ba0ee0c3b15d25d976c45f2c2b9" },
      { "J0-SECP256K1-TEST", "0", "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", "0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000007", "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", "0000000000000000000000000000000000000000000000000000000000000001", "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8" },
   };
   std::vector<uint8_t> private_key(32,0); private_key.back() = 1;
   std::vector<uint8_t> digest(32,0); digest[0] = 1;
   std::vector<uint8_t> table(128);
   for(size_t i = 0; i != table.size(); ++i) { table[i] = static_cast<uint8_t>(i % 16); }
   for(const auto& row : domains) {
      const std::string name(row[0]);
      const auto value = [&](size_t i) { return Botan::BigInt("0x" + std::string(row[i+2])); };
      const auto make_group = [&] {
         return Botan::EC_Group(value(0),value(1),value(2),value(5),value(6),value(3),value(4));
      };
      if(row[1][0] == '0') {
         result.test_throws("forbidden numerical domain " + name,[&] {
            Botan::OZMST286_Alg2 reject(make_group(),rng);
         });
         continue;
      }
      const auto group = make_group();
      Botan::OZMST286_Alg2 algorithm(group,rng);
      const auto point = algorithm.public_key(private_key,rng);
      const auto expected = Botan::hex_decode("04" + std::string(row[7]) + std::string(row[8]));
      result.test_bin_eq(name + " scalar one gives generator",point,expected);
      result.test_is_true(name + " public subgroup",algorithm.valid_public_key(point));
      const auto signature = algorithm.sign_digest(private_key,digest,rng);
      result.test_sz_eq(name + " signature size",signature.size(),64);
      result.test_is_true(name + " raw signature",algorithm.verify_digest(point,digest,signature));
      auto altered = digest; altered[0] ^= 2;
      result.test_is_true(name + " altered digest",!algorithm.verify_digest(point,altered,signature));
      Botan::OZMST286_Alg2_PrivateKey key(group,private_key,table,rng);
      result.test_is_true(name + " native key checks",key.check_key(rng,true));
      const auto public_key = key.public_key();
      const auto options = Botan::PK_Signature_Options().with_externally_computed_prehash();
      Botan::PK_Signer signer(key,rng,options);
      Botan::PK_Verifier verifier(*public_key,options);
      result.test_is_true(name + " native prehash",verifier.verify_message(digest,signer.sign_message(digest,rng)));
      if(value(4) == 4) {
         const auto outside = Botan::hex_decode("040000000000000000000000000000000000000000000000000000000000000008ed3581bec3a800b4e42f823268b76d5802ff206853353b55a2b91452f2adfd07");
         const auto decoded = Botan::EC_AffinePoint::deserialize_uncompressed(group,outside);
         result.test_is_true("cofactor fixture is on curve",decoded.has_value());
         if(decoded) {
            Botan::Null_RNG public_rng;
            const auto q_minus_one = Botan::EC_Scalar::one(group).negate();
            result.test_is_true("cofactor fixture is outside subgroup",
               decoded->mul(q_minus_one,public_rng) != decoded->negate());
         }
         result.test_is_true("full public validator rejects off-subgroup point",!algorithm.valid_public_key(outside));
         result.test_is_true("raw verifier rejects off-subgroup point",!algorithm.verify_digest(outside,digest,signature));
         result.test_throws<Botan::Invalid_Argument>("native key rejects off-subgroup point",[&] {
            Botan::OZMST286_Alg2_PublicKey reject(group,outside,table,rng);
         });
         const auto message_signature = algorithm.sign_message(private_key,digest,table,rng);
         result.test_is_true("message verifier rejects off-subgroup point",!algorithm.verify_message(outside,digest,table,message_signature));
      }
   }
   const auto builtin = Botan::EC_Group::from_name("secp256k1");
   result.test_is_true("generic builtin group remains accepted",builtin.verify_group(rng,true));
   result.test_throws<Botan::Invalid_Argument>("Ozmst excludes builtin j=0",[&] {
      Botan::OZMST286_Alg2 reject(builtin,rng);
   });
   return result;
}

// Scripted public candidate bytes. Blinding uses the supplied fallback only
// after all scripted candidates have been consumed; never a production RNG.
class Nonce_Test_RNG final : public Botan::RandomNumberGenerator {
 public:
   Nonce_Test_RNG(std::vector<std::vector<uint8_t>> values, Botan::RandomNumberGenerator& fallback,
                  bool constant_one=false, bool fail=false) :
      m_values(std::move(values)),m_fallback(fallback),m_constant_one(constant_one),m_fail(fail) {}
   std::string name() const override { return "Ozmst public candidate fixture"; }
   bool accepts_input() const override { return false; }
   bool is_seeded() const override { return true; }
   void clear() override { m_position=0;m_calls=0; }
   size_t scripted_calls() const { return m_position; }
   size_t total_calls() const { return m_calls; }
 private:
   void fill_bytes_with_input(std::span<uint8_t> output,std::span<const uint8_t>) override {
      if(++m_calls>1024) { throw Botan::Internal_Error("test source request guard"); }
      if(m_fail) {
         std::fill(output.begin(),output.end(),0xA5);
         throw Botan::Internal_Error("controlled RNG failure");
      }
      if(m_constant_one) {
         std::fill(output.begin(),output.end(),0);
         if(!output.empty()) { output.back()=1; }
      } else if(m_position<m_values.size()) {
         const auto& value=m_values[m_position++];
         if(output.size()!=value.size()) { throw Botan::Internal_Error("unexpected scripted candidate size"); }
         std::copy(value.begin(),value.end(),output.begin());
      } else {
         m_fallback.randomize(output);
      }
   }
   std::vector<std::vector<uint8_t>> m_values;
   Botan::RandomNumberGenerator& m_fallback;
   bool m_constant_one,m_fail;
   size_t m_position=0,m_calls=0;
};

Test::Result ozmst286_alg2_cofactor_backend_tests() {
   Test::Result result("OZMST286 algorithm 2 generic cofactor backend");
   auto& rng=Botan::system_rng();
   const Botan::EC_Group group(
      Botan::BigInt("0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd97"),Botan::BigInt("0xc2173f1513981673af4892c23035a27ce25e2013bf95aa33b22c656f277e7335"),Botan::BigInt("0x295f9bae7428ed9ccc20e7c359a9d41a22fccd9108e17bf7ba9337a6f8ae9513"),
      Botan::BigInt("0x91e38443a5e82c0d880923425712b2bb658b9196932e02c78b2582fe742daa28"),Botan::BigInt("0x32879423ab1a0375895786c4bb46e9565fde0b5344766740af268adb32322e5c"),Botan::BigInt("0x400000000000000000000000000000000fd8cddfc87b6635c115af556c360c67"),Botan::BigInt(4));
   result.test_is_true("Cofactor4 uses generic backend",group.engine()==Botan::EC_Group_Engine::Generic);
   result.test_sz_eq("Cofactor4 order is255 bits",group.get_order_bits(),255);
   result.test_sz_eq("Cofactor4 field is256 bits",group.get_p_bits(),256);
   Botan::OZMST286_Alg2 algorithm(group,rng);
   std::vector<uint8_t> key(32,0);key.back()=1;
   std::vector<uint8_t> digest(32,0);digest.front()=1;
   const auto public_key=algorithm.public_key(key,rng);
   // Public private-scalar1/digest1/nonce fixtures independently derived using
   // Python integer/affine arithmetic. Allfour possible x=r+j*q classes occur.
   const std::array<std::array<const char*,2>,4> signatures={{
      {"nonce7 x=r+0q", "3508bea1bde4908b6c2572d32da08ff7f5741780e20e0a966e0f4ea20eac30b53508bea1bde4908b6c2572d32da08ff7f5741780e20e0a966e0f4ea20eac30bc"},
      {"nonce3 x=r+1q", "1655981fbea13e5803b5146892a00ca5e5c2ed55c1a97f9b336bbbf1915121491655981fbea13e5803b5146892a00ca5e5c2ed55c1a97f9b336bbbf19151214c"},
      {"nonce1 x=r+2q", "11e38443a5e82c0d880923425712b2bb45d9f5d70237365c08fa24539bc1915a11e38443a5e82c0d880923425712b2bb45d9f5d70237365c08fa24539bc1915b"},
      {"nonce2 x=r+3q", "28c6740e58d616ca220db7da0d9c3e1985b41d443281b5d3343355140e49f21728c6740e58d616ca220db7da0d9c3e1985b41d443281b5d3343355140e49f219"},
   }};
   for(const auto& row:signatures) {
      result.test_is_true(row[0],algorithm.verify_digest(public_key,digest,Botan::hex_decode(row[1])));
   }
   const auto generator=Botan::EC_AffinePoint::generator(group);
   const auto one=Botan::EC_Scalar::one(group);
   const auto two=one+one;
   const auto zero=one-one;
   const auto q_minus_one=one.negate();
   Botan::Null_RNG public_rng;
   const auto outside=Botan::EC_AffinePoint::deserialize_uncompressed(group,
      Botan::hex_decode("040000000000000000000000000000000000000000000000000000000000000008ed3581bec3a800b4e42f823268b76d5802ff206853353b55a2b91452f2adfd07"));
   const auto small=Botan::EC_AffinePoint::deserialize_uncompressed(group,Botan::hex_decode("040100fe73f595ff158e974b44d478d9588744fe5c192ac47ea63075dce7a14aaa0000000000000000000000000000000000000000000000000000000000000000"));
   result.test_is_true("Off-subgroup point decodes",outside.has_value());
   result.test_is_true("Small-order point decodes",small.has_value());
   const auto point_check=[&](const std::string& label,const Botan::EC_AffinePoint& point) {
      for(const auto& scalar:{zero,one,two,q_minus_one}) {
         const auto expected=point.mul(scalar,public_rng);
         Nonce_Test_RNG controlled({},rng,true);
         result.test_is_true(label+" controlled blinding preserves full-group product",point.mul(scalar,controlled)==expected);
         result.test_is_true(label+" random blinding preserves full-group product",point.mul(scalar,rng)==expected);
      }
   };
   point_check("Generator",generator);
   if(outside) {
      point_check("Off-subgroup point",*outside);
      result.test_is_true("Unblinded subgroup test rejects outside point",outside->mul(q_minus_one,public_rng)!=outside->negate());
      result.test_is_true("Public validator rejects outside point",!algorithm.valid_public_key(outside->serialize_uncompressed<std::vector<uint8_t>>()));
   }
   if(small) {
      point_check("Small-order point",*small);
      result.test_is_true("Four times small-order point is identity",small->mul(two,public_rng).mul(two,public_rng).is_identity());
      result.test_is_true("Public validator rejects small-order point",!algorithm.valid_public_key(small->serialize_uncompressed<std::vector<uint8_t>>()));
   }
   Nonce_Test_RNG controlled({},rng,true);
   result.test_is_true("Cofactor4 blinded scalar one is generator",Botan::EC_AffinePoint::g_mul(one,controlled)==generator);
   result.test_is_true("Cofactor4 blinded q-1 is negative generator",Botan::EC_AffinePoint::g_mul(q_minus_one,rng)==generator.negate());
   const auto expected_r=Botan::EC_Scalar::from_bytes_mod_order(group,Botan::hex_decode("11e38443a5e82c0d880923425712b2bb45d9f5d70237365c08fa24539bc1915a"));
   result.test_is_true("Generator x is fully reduced",Botan::EC_Scalar::gk_x_mod_order(one,rng)==expected_r);
   return result;
}

Test::Result ozmst286_alg2_rng_tests() {
   Test::Result result("OZMST286 algorithm 2 bounded scalar RNG");
   auto& rng=Botan::system_rng();
#if defined(BOTAN_HAS_PCURVES_GENERIC)
   for(const std::string name:{"secp224r1","secp256r1","brainpool256r1"}) {
      const Botan::EC_Group g(name);
      const auto curve=Botan::PCurve::PrimeOrderCurve::from_params(g.get_p(),g.get_a(),g.get_b(),
         g.get_g_x(),g.get_g_y(),g.get_order());
      result.test_is_true(name+" generic backend", bool(curve));
      if(!curve) { continue; }
      Nonce_Test_RNG fixture({},rng,true);
      const auto point=curve->point_to_affine(curve->mul_by_g(curve->scalar_one(),fixture));
      const bool identity=curve->affine_point_is_identity(point);
      result.test_is_true(name+" zero projective components preserve point", !identity);
      const size_t width=curve->field_element_bytes();
      std::vector<uint8_t> expected(1+2*width),actual(expected.size());
      curve->serialize_point(expected,curve->generator());
      if(!identity) {
         curve->serialize_point(actual,point);
         result.test_bin_eq(name+" blinded scalar one equals generator",actual,expected);
      }
      std::vector<uint8_t> compressed(1+width);
      compressed[0]=2|(expected.back()&1);
      std::copy_n(expected.begin()+1,width,compressed.begin()+1);
      const auto decoded=curve->deserialize_point_compressed(compressed);
      result.test_is_true(name+" generic compressed generator",bool(decoded));
      if(decoded) {
         curve->serialize_point(actual,*decoded);
         result.test_bin_eq(name+" generic compressed roundtrip",actual,expected);
      }
      g.get_p().serialize_to(std::span(compressed).subspan(1));
      result.test_is_true(name+" compressed x equals p rejected",!curve->deserialize_point_compressed(compressed));
   }
#endif
   const std::array<Botan::EC_Group,2> groups={
      Botan::EC_Group(
         Botan::BigInt("0x8000000000000000000000000000000000000000000000000000000000000431"),Botan::BigInt(7),
         Botan::BigInt("0x5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E"),Botan::BigInt(2),
         Botan::BigInt("0x8E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8"),
         Botan::BigInt("0x8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3"),Botan::BigInt(1)),
      Botan::EC_Group(
         Botan::BigInt("0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd97"),
         Botan::BigInt("0xc2173f1513981673af4892c23035a27ce25e2013bf95aa33b22c656f277e7335"),
         Botan::BigInt("0x295f9bae7428ed9ccc20e7c359a9d41a22fccd9108e17bf7ba9337a6f8ae9513"),
         Botan::BigInt("0x91e38443a5e82c0d880923425712b2bb658b9196932e02c78b2582fe742daa28"),
         Botan::BigInt("0x32879423ab1a0375895786c4bb46e9565fde0b5344766740af268adb32322e5c"),
         Botan::BigInt("0x400000000000000000000000000000000fd8cddfc87b6635c115af556c360c67"),Botan::BigInt(4))};
   for(const auto& group:groups) {
      const Botan::OZMST286_Alg2 algorithm(group,rng);
      std::vector<uint8_t> zero(32,0),one=zero,digest=zero,q=zero,q_plus_one=zero;
      one.back()=1;digest[0]=1;
      group.get_order().serialize_to(q);
      (group.get_order()+1).serialize_to(q_plus_one);
      const auto point=algorithm.public_key(one,rng);
      Nonce_Test_RNG range({zero,q,q_plus_one,one},rng);
      const auto signature=algorithm.sign_digest(one,digest,range);
      result.test_sz_eq("zero/q/q+1 are rejected before multiplication",range.scripted_calls(),4);
      const auto r=group.get_g_x()%group.get_order();
      std::vector<uint8_t> expected(64);
      r.serialize_to(std::span(expected).first(32));
      ((r+1)%group.get_order()).serialize_to(std::span(expected).last(32));
      result.test_bin_eq("k=1 independent scalar equations",signature,expected);
      result.test_is_true("controlled signature verifies",algorithm.verify_digest(point,digest,signature));
      std::vector<std::vector<uint8_t>> rejected(129,zero);rejected.back()=one;
      Nonce_Test_RNG exhausted(rejected,rng);
      result.test_throws<Botan::Internal_Error>("signature stops before valid 129th draw",[&] {
         algorithm.sign_digest(one,digest,exhausted);
      });
      result.test_sz_eq("signature candidate budget",exhausted.scripted_calls(),128);
      Nonce_Test_RNG key_exhausted(rejected,rng);
      result.test_throws<Botan::Internal_Error>("raw private scalar candidate exhaustion",[&] {
         algorithm.generate_private_scalar(key_exhausted);
      });
      result.test_sz_eq("key candidate budget",key_exhausted.scripted_calls(),128);
      Nonce_Test_RNG key_range({zero,q,q_plus_one,one},rng);
      result.test_bin_eq("private scalar uses same range rule",algorithm.generate_private_scalar(key_range),one);
      result.test_sz_eq("private scalar range draw count",key_range.scripted_calls(),4);
      Nonce_Test_RNG fail({},rng,false,true);
      result.test_throws<Botan::Internal_Error>("source exception propagates",[&] {algorithm.sign_digest(one,digest,fail);});
      result.test_sz_eq("no fallback after source exception",fail.total_calls(),1);
      Nonce_Test_RNG key_fail({},rng,false,true);
      result.test_throws<Botan::Internal_Error>("private scalar source exception",[&] {algorithm.generate_private_scalar(key_fail);});
      result.test_sz_eq("key source failure has no fallback",key_fail.total_calls(),1);
      // k=d=1 and e=-r mod q force s=0 without changing EC arithmetic.
      std::vector<uint8_t> s_zero_digest(32);
      (group.get_order()-r).serialize_to(s_zero_digest);std::reverse(s_zero_digest.begin(),s_zero_digest.end());
      Nonce_Test_RNG ones({},rng,true);
      std::string failure;
      try {algorithm.sign_digest(one,s_zero_digest,ones);} catch(const Botan::Internal_Error& e) {failure=e.what();}
      result.test_is_true("s=0 retries are bounded",failure.find("signature retries exhausted")!=std::string::npos);
      result.test_is_true("s=0 did not hit test guard",ones.total_calls()<1024);
      std::vector<uint8_t> table(128);for(size_t i=0;i<table.size();++i) {table[i]=static_cast<uint8_t>(i%16);}
      Botan::OZMST286_Alg2_PrivateKey native(group,one,table,rng);
      auto public_key=native.public_key();
      Botan::PK_Signer raw(native,rng,Botan::PK_Signature_Options().with_externally_computed_prehash());
      Botan::PK_Verifier raw_verify(*public_key,Botan::PK_Signature_Options().with_externally_computed_prehash());
      Nonce_Test_RNG native_exhausted(rejected,rng);
      result.test_throws<Botan::Internal_Error>("native prehash exhaustion",[&] {raw.sign_message(digest,native_exhausted);});
      result.test_sz_eq("native prehash candidate budget",native_exhausted.scripted_calls(),128);
      result.test_throws<Botan::Invalid_Argument>("failed prehash was consumed",[&] {raw.signature(rng);});
      result.test_is_true("prehash operation recovers",raw_verify.verify_message(digest,raw.sign_message(digest,rng)));
      Botan::PK_Signer message(native,rng);Botan::PK_Verifier message_verify(*public_key);
      Nonce_Test_RNG message_exhausted(rejected,rng);
      result.test_throws<Botan::Internal_Error>("native message exhaustion",[&] {message.sign_message(digest,message_exhausted);});
      result.test_sz_eq("native message candidate budget",message_exhausted.scripted_calls(),128);
      result.test_is_true("failed message input was reset",message_verify.verify_message({},message.signature(rng)));
      result.test_is_true("message operation recovers",message_verify.verify_message(digest,message.sign_message(digest,rng)));
      Nonce_Test_RNG native_key_source({},rng,true);
      Botan::OZMST286_Alg2_PrivateKey generated(native_key_source,group,table);
      result.test_bin_eq("native key constructor uses scalar sampler",generated.raw_private_key_bits(),one);
   }
   return result;
}

BOTAN_REGISTER_TEST_FN("pubkey", "ozmst286_alg2", ozmst286_alg2_tests, ozmst286_alg2_domain_tests, ozmst286_alg2_rng_tests, ozmst286_alg2_cofactor_backend_tests);
}  // namespace
}  // namespace Botan_Tests
#endif
