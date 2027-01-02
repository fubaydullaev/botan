/* Public synthetic profiles exercising Botan's native X.509 path engine. */
#include <botan/asn1_obj.h>
#include <botan/ber_dec.h>
#include <botan/bigint.h>
#include <botan/certstor.h>
#include <botan/ec_group.h>
#include <botan/hex.h>
#include <botan/internal/ozmst285.h>
#include <botan/internal/ozmst286_alg2.h>
#include <botan/pk_ops.h>
#include <botan/system_rng.h>
#include <botan/x509_crl.h>
#include <botan/x509cert.h>
#include <botan/x509path.h>
#include <array>
#include <fstream>
#include <iostream>
#include <sstream>

using Bytes = std::vector<uint8_t>;
using Row = std::vector<std::string>;
static const std::string key_oid = "1.2.860.3.15.2.1.2.1";
static const std::string hash_oid = "1.2.860.3.15.2.3.2.1.1";
static const std::string sig_oid = "1.2.860.3.15.2.1.2.2.2.";
static const Bytes table = Botan::hex_decode("0a040506080103070d0c0e0009020b0f050f0400020d0b09010706030c0e0a08070f0c0e09040100030b0502060a080d040a070c000f02080e0106050d0b09030706040b090c020a0108000e0f0d0305070602040d090f000a01050b080e0c030d0e04010700050a030c080f0602090b01030a09050b040f0806070e0d00020c");
static void check(bool ok, const char* message) {
   if(!ok) throw std::runtime_error(message);
}
static Row split(std::string line) {
   if(!line.empty() && line.back() == '\r') line.pop_back();
   std::istringstream input(line);
   Row fields;
   std::string field;
   while(std::getline(input,field,'|')) fields.push_back(field);
   return fields;
}
class ExplicitVerification final : public Botan::PK_Ops::Verification {
   public:
      ExplicitVerification(const Botan::EC_Group& group, Bytes point) :
         m_algorithm(group,Botan::system_rng()), m_point(std::move(point)), m_hash(table) {}
      void update(std::span<const uint8_t> data) override { m_hash.update(data); }
      bool is_valid_signature(std::span<const uint8_t> signature) override {
         const auto digest=m_hash.final();
         if(signature.size()!=64) return false;
         Bytes raw(signature.begin()+32,signature.end());
         raw.insert(raw.end(),signature.begin(),signature.begin()+32);
         return m_algorithm.verify_digest(m_point,digest,raw);
      }
      std::string hash_function() const override { return "OZMST285-ALG2-EXPLICIT"; }
   private:
      Botan::OZMST286_Alg2 m_algorithm;
      Bytes m_point;
      Botan::OZMST285_Alg2_Explicit m_hash;
};
class ExplicitPublicKey final : public Botan::OZMST286_Alg2_PublicKey {
   public:
      ExplicitPublicKey(const Botan::EC_Group& group, Bytes point, size_t profile) :
         Botan::OZMST286_Alg2_PublicKey(group,point,table,Botan::system_rng()), m_profile(profile) {}
      std::unique_ptr<Botan::PK_Ops::Verification> create_x509_verification_op(
         const Botan::AlgorithmIdentifier& algorithm, std::string_view provider) const override {
         if(!provider.empty() || !algorithm.parameters_are_empty() ||
            algorithm.oid().to_string()!=sig_oid+std::to_string(m_profile+2))
            throw Botan::Decoding_Error("Unrecognized synthetic signature parameters");
         return std::make_unique<ExplicitVerification>(m_group,m_public_point);
      }
      Botan::Signature_Format _default_x509_signature_format() const override {
         return Botan::Signature_Format::Standard;
      }
   private:
      size_t m_profile;
};
class ExplicitPolicy final : public Botan::Path_Validation_Policy {
   public:
      explicit ExplicitPolicy(const std::string& file) {
         std::ifstream input(file);
         std::string line;
         while(std::getline(input,line)) {
            auto f=split(line);
            check(f.size()==13,"Invalid explicit curve vector");
            size_t index=std::stoul(f[0]);
            if(index%9==0) {
               m_domains.at(index/9)=Botan::EC_Group(Botan::BigInt("0x"+f[2]),Botan::BigInt("0x"+f[3]),
                  Botan::BigInt("0x"+f[4]),Botan::BigInt("0x"+f[7]),Botan::BigInt("0x"+f[8]),
                  Botan::BigInt("0x"+f[5]),Botan::BigInt("0x"+f[6]));
            }
         }
         for(size_t i=0;i<4;++i) {
            check(m_domains[i].initialized(),"Missing test domain");
            Botan::OID::register_oid(Botan::OID(sig_oid+std::to_string(i+2)),
                                    "OZMST-SYNTHETIC-SIG-"+std::to_string(i+1));
         }
      }
      std::unique_ptr<Botan::Public_Key> public_key_for(const Botan::X509_Certificate& cert) const override {
         const auto& alg=cert.subject_public_key_algo();
         if(alg.oid().to_string()!=key_oid) return Path_Validation_Policy::public_key_for(cert);
         Botan::OID curve,hash;
         Botan::BER_Decoder(alg.parameters()).start_sequence().decode(curve).decode(hash).end_cons().verify_end();
         check(hash.to_string()==hash_oid,"Unknown test hash parameters");
         size_t i=0;
         while(i<4 && curve.to_string()!=key_oid+"."+std::to_string(i+1)) ++i;
         check(i<4,"Unknown test curve parameters");
         Bytes raw;
         Botan::BER_Decoder(cert.subject_public_key_bitstring()).decode(raw,Botan::ASN1_Type::OctetString).verify_end();
         check(raw.size()==64,"Wrong test public-key width");
         Bytes point{4};
         point.insert(point.end(),raw.rbegin()+32,raw.rend());
         point.insert(point.end(),raw.rbegin(),raw.rbegin()+32);
         return std::make_unique<ExplicitPublicKey>(m_domains.at(i),point,i);
      }
      bool key_is_acceptable(const Botan::Public_Key& key) const override {
         return dynamic_cast<const ExplicitPublicKey*>(&key)!=nullptr || Path_Validation_Policy::key_is_acceptable(key);
      }
      bool hash_is_trusted(std::string_view name) const override {
         return name=="OZMST285-ALG2-EXPLICIT" || Path_Validation_Policy::hash_is_trusted(name);
      }
      Botan::Certificate_Policy_Options options;
      Botan::Certificate_Policy_Options certificate_policy_options() const override { return options; }
      bool require_self_signed_trust_anchors() const override { return false; }
      bool require_revocation_information() const override { return true; }
      bool ocsp_all_intermediates() const override { return true; }
   private:
      std::array<Botan::EC_Group,4> m_domains;
};
static Botan::X509_Certificate cert(const std::string& h) { return Botan::X509_Certificate(Botan::hex_decode(h)); }
static Botan::X509_CRL crl(const std::string& h) { return Botan::X509_CRL(Botan::hex_decode(h)); }
static std::string tamper(std::string h) { h.back()=h.back()=='0'?'1':'0';return h; }
static bool validate(const ExplicitPolicy& policy,const Botan::X509_Certificate& root,
                     const Botan::X509_Certificate& intermediate,const Botan::X509_Certificate& leaf,
                     const Botan::X509_CRL& root_crl,const Botan::X509_CRL& leaf_crl,
                     std::string& result) {
   Botan::Certificate_Store_In_Memory store(root);
   store.add_crl(root_crl);
   store.add_crl(leaf_crl);
   auto at=std::chrono::system_clock::from_time_t(1797897600);
   auto validation=Botan::x509_path_validate(std::vector<Botan::X509_Certificate>{leaf,intermediate},policy,
      std::vector<Botan::Certificate_Store*>{&store},"",Botan::Usage_Type::UNSPECIFIED,at);
   result=validation.result_string();
   return validation.successful_validation();
}
static void delta_tests(const ExplicitPolicy& policy,const std::string& file) {
   using Code=Botan::Certificate_Status_Code;
   const auto at=std::chrono::system_clock::from_time_t(1797897600);
   std::ifstream input(file);
   std::string line;
   size_t accepted=0,rejected=0,name_accepted=0,name_rejected=0;
   while(std::getline(input,line)) {
      auto f=split(line);
      check(f.size()==20,"Invalid delta and scoped CRL fixture");
      auto root=cert(f[0]),ca=cert(f[1]),leaf=cert(f[2]);
      const std::vector<Botan::X509_Certificate> path{leaf,ca,root};
      auto chain=Botan::PKIX::check_chain(path,at,"",Botan::Usage_Type::UNSPECIFIED,policy);
      check(Botan::PKIX::overall_status(chain)==Code::VERIFIED,"Delta fixture path invalid");
      const auto root_crl=crl(f[3]);
      auto run=[&](const std::optional<Botan::X509_CRL>& complete,const Botan::X509_CRL& delta) {
         auto status=Botan::PKIX::check_crl(path,{complete,root_crl},{delta},at,policy);
         auto all=chain;
         Botan::PKIX::merge_revocation_status(all,status,{},policy);
         return Botan::PKIX::overall_status(all);
      };
      check(run(crl(f[4]),crl(f[5]))==Code::VERIFIED,"Delta hold removal rejected");accepted++;
      check(run(crl(f[10]),crl(f[6]))==Code::CERT_IS_REVOKED,"Delta revocation not detected");rejected++;
      check(run(crl(f[10]),crl(f[7]))==Code::CRL_INVALID_DELTA,"Incompatible base accepted");rejected++;
      check(run(crl(f[10]),crl(f[8]))==Code::CRL_INVALID_DELTA,"Mismatched AKI accepted");rejected++;
      check(run(crl(f[9]),crl(f[5]))!=Code::VERIFIED,"Permanent revocation cleared");rejected++;
      check(run(std::nullopt,crl(f[5]))!=Code::VERIFIED,"Delta without base accepted");rejected++;
      check(run(crl(f[10]),crl(tamper(f[6])))==Code::CRL_BAD_SIGNATURE,"Tampered delta accepted or misclassified");rejected++;
      auto standalone=Botan::PKIX::check_crl(path,{crl(f[5]),root_crl},at,policy);
      check(standalone[0].contains(Code::CRL_HAS_UNKNOWN_CRITICAL_EXTENSION),"Delta treated as complete CRL");rejected++;
      check(run(crl(f[4]),crl(f[11]))!=Code::VERIFIED,"Future-dated hold release accepted");rejected++;
      bool invalid_complete=false;
      try { (void)crl(f[12]); } catch(const Botan::Decoding_Error&) { invalid_complete=true; }
      check(invalid_complete,"Complete CRL with removeFromCRL accepted");rejected++;
      auto scoped=[&](const std::vector<Botan::X509_CRL>& lists) {
         Botan::Certificate_Store_In_Memory store(root);
         store.add_crl(root_crl);
         for(const auto& list : lists) store.add_crl(list);
         return Botan::x509_path_validate(std::vector<Botan::X509_Certificate>{leaf,ca},policy,store,
                                         "",Botan::Usage_Type::UNSPECIFIED,at).result();
      };
      check(scoped({crl(f[17]),crl(f[18])})==Code::VERIFIED,"Combined CRL reason coverage rejected");
      check(scoped({crl(f[17])})==Code::NO_REVOCATION_DATA,"Incomplete reason coverage accepted");
      check(scoped({crl(f[19]),crl(f[18])})==Code::CERT_IS_REVOKED,"Partitioned CRL revocation missed");
      check(scoped({crl(tamper(f[17])),crl(f[18])})!=Code::VERIFIED,"Unauthenticated reason coverage accepted");
      const auto name_ca=cert(f[13]);
      auto name_status=[&](size_t index){
         return Botan::PKIX::overall_status(Botan::PKIX::check_chain(
            {cert(f[index]),name_ca,root},at,"",Botan::Usage_Type::UNSPECIFIED,policy));
      };
      check(name_status(14)==Code::VERIFIED,"Permitted DNS name rejected");name_accepted++;
      check(name_status(15)==Code::NAME_CONSTRAINT_ERROR,"Excluded DNS name accepted");name_rejected++;
      check(name_status(16)==Code::NAME_CONSTRAINT_ERROR,"Out-of-scope DNS name accepted");name_rejected++;
   }
   check(accepted==20&&rejected==180&&name_accepted==20&&name_rejected==40,"Wrong delta/name test inventory");
   std::cout<<"Standalone Botan delta CRL: "<<accepted<<" accepted, "<<rejected<<" rejected\n";
   std::cout<<"Native Botan partitioned CRLs: 20 accepted, 60 rejected\n";
   std::cout<<"Standalone Botan DNS name constraints: "<<name_accepted<<" accepted, "<<name_rejected<<" rejected\n";
}

static void policy_tests(ExplicitPolicy& policy,const std::string& file) {
   using Code=Botan::Certificate_Status_Code;
   const auto at=std::chrono::system_clock::from_time_t(1797897600);
   const Botan::OID initial("1.3.6.1.4.1.32473.1");
   std::ifstream input(file);
   std::string line;
   int accepted=0,rejected=0,revocation_paths=0;
   while(std::getline(input,line)) {
      const auto f=split(line);
      check(f.size()>=10,"Invalid policy fixture");
      policy.options={ {initial}, f[2]=="true", f[3]=="true", f[4]=="true" };
      const std::vector<Botan::X509_Certificate> path{cert(f[9]),cert(f[8]),cert(f[7])};
      const auto status=Botan::PKIX::overall_status(Botan::PKIX::check_chain(
         path,at,"",Botan::Usage_Type::UNSPECIFIED,policy));
      const bool revocation_case=f[5]=="true";
      if(revocation_case) {
         check(status==Code::VERIFIED,"Policy check rejected an otherwise valid revocation case");
         Botan::Certificate_Store_In_Memory store(path.back());
         std::vector<Botan::X509_Certificate> certificates{path[0], path[1]};
         for(size_t i=10; i<f.size(); ++i) {
            if(f[i].starts_with("R:")) {
               store.add_crl(Botan::X509_CRL(Botan::hex_decode(f[i].substr(2))));
            } else if(f[i].starts_with("C:")) {
               certificates.push_back(cert(f[i].substr(2)));
            }
         }
         const auto result=Botan::x509_path_validate(certificates,policy,store,"",Botan::Usage_Type::UNSPECIFIED,at);
         if(result.successful_validation()!=(f[1]=="true")) {
            throw std::runtime_error(f[0]+": wrong native CRL result "+result.result_string());
         }
         revocation_paths++;
         continue;
      }
      const bool expected=f[1]=="true";
      if(expected) {
         if(status!=Code::VERIFIED) throw std::runtime_error(f[0]+": unexpectedly rejected with "+std::to_string(static_cast<int>(status)));
         const auto valid=Botan::PKIX::certificate_policies(path,policy.options);
         check(valid && valid->contains(initial),"Missing expected policy output");
         accepted++;
      } else {
         const auto wanted=(f[0]=="excluded DNS"||f[0]=="outside DNS") ? Code::NAME_CONSTRAINT_ERROR : Code::CERT_POLICY_ERROR;
         if(status!=wanted) throw std::runtime_error(f[0]+": wrong rejection "+std::to_string(static_cast<int>(status)));
         rejected++;
      }
   }
   check(accepted==60&&rejected==100&&revocation_paths==120,"Wrong certificate policy inventory");
   std::cout<<"Botan policy graph: "<<accepted<<" accepted, "<<rejected<<" rejected; "<<revocation_paths
            <<" revocation-case paths checked by native validation\n";
   policy.options={};
}

static void stress_tests(ExplicitPolicy& policy,const std::string& file) {
   using Code=Botan::Certificate_Status_Code;
   const auto at=std::chrono::system_clock::from_time_t(1797897600);
   const Botan::OID selected("1.3.6.1.4.1.32473.99.1.1");
   const Botan::OID unrelated("1.3.6.1.4.1.32473.99.99.1");
   std::ifstream input(file);
   std::string line;
   size_t accepted=0,rejected=0;
   while(std::getline(input,line)) {
      const auto fields=split(line);
      check(fields.size()==12,"Invalid deep policy path");
      std::vector<Botan::X509_Certificate> path;
      for(const auto& field:fields) path.push_back(cert(field));
      auto validate=[&] {
         return Botan::PKIX::overall_status(Botan::PKIX::check_chain(
            path,at,"",Botan::Usage_Type::UNSPECIFIED,policy));
      };
      policy.options={{},true,false,false};
      check(validate()==Code::VERIFIED,"Many-to-many policy graph rejected");
      const auto all=Botan::PKIX::certificate_policies(path,policy.options);
      check(all && all->size()==8 && all->contains(selected),"Unexpected authority policies");
      accepted++;
      policy.options={{selected},true,false,false};
      check(validate()==Code::VERIFIED,"Explicit initial policy rejected");
      const auto selected_set=Botan::PKIX::certificate_policies(path,policy.options);
      check(selected_set && *selected_set==std::set<Botan::OID>{selected},"Unexpected constrained policies");
      accepted++;
      policy.options.inhibit_policy_mapping=true;
      check(validate()==Code::CERT_POLICY_ERROR,"Inhibited deep mapping accepted");rejected++;
      policy.options={{unrelated},true,false,false};
      check(validate()==Code::CERT_POLICY_ERROR,"Unrelated initial policy accepted");rejected++;
      policy.options={{selected},true,false,false};
      path[3]=cert(tamper(fields[3]));
      check(validate()==Code::SIGNATURE_ERROR,"Tampered deep path accepted");rejected++;
   }
   check(accepted==8&&rejected==12,"Wrong stress inventory");
   std::cout<<"Deep policy graph: "<<accepted<<" accepted, "<<rejected<<" rejected\n";
   policy.options={};
}

// Evidence order: original, replacement, link, previous and current leaves,
// independent CA and leaf, then initial, pre/post-revocation and foreign CRLs.
// Only the selected anchor is trusted. Other certificates are untrusted inputs.
static int rotation(ExplicitPolicy& policy,const std::string& file) {
   std::ifstream input(file);
   std::string line;
   check(bool(std::getline(input,line)),"Read rotation evidence");
   const auto fields=split(line);
   check(fields.size()==11,"Expected seven certificates and four complete CRLs");
   std::vector<Botan::X509_Certificate> certs;
   std::vector<Botan::X509_CRL> lists;
   for(size_t i=0;i<7;++i) certs.push_back(cert(fields[i]));
   for(size_t i=7;i<11;++i) lists.push_back(crl(fields[i]));
   check(certs[0].subject_dn()==certs[5].subject_dn() &&
         certs[0].subject_public_key_bitstring()!=certs[5].subject_public_key_bitstring() &&
         certs[1].subject_public_key_bitstring()!=certs[5].subject_public_key_bitstring() &&
         certs[1].subject_public_key_bitstring()==certs[2].subject_public_key_bitstring(),
         "Expected a replacement link and an unrelated same-name control");
   using Code=Botan::Certificate_Status_Code;
   const auto at=lists[2].this_update().to_std_timepoint();
   certs.push_back(cert(tamper(fields[2])));
   lists.push_back(crl(tamper(fields[8])));
   auto validate_case=[&](const char* label,size_t anchor,size_t leaf,size_t list,std::initializer_list<size_t> candidates, Botan::Certificate_Status_Code expected, bool include_initial=false) {
      Botan::Certificate_Store_In_Memory store(certs[anchor]);
      if(include_initial) store.add_crl(lists[0]);
      store.add_crl(lists[list]);
      std::vector<Botan::X509_Certificate> path{certs[leaf]};
      for(size_t index:candidates) path.push_back(certs[index]);
      const auto result=Botan::x509_path_validate(path,policy,store,"",Botan::Usage_Type::UNSPECIFIED,at);
      std::cout<<label<<": "<<static_cast<int>(result.result())<<" "<<result.result_string()<<"\n";
      check(result.result()==expected,"Unexpected Botan rollover result");
   };
   validate_case("initial",0,3,0,{},Code::VERIFIED);
   validate_case("current",1,4,1,{},Code::VERIFIED);
   validate_case("current after",1,4,2,{},Code::VERIFIED);
   validate_case("other",5,6,3,{},Code::VERIFIED);
   validate_case("no link",0,3,1,{1},Code::CRL_BAD_SIGNATURE);
   validate_case("linked",0,3,1,{2},Code::VERIFIED);
   validate_case("revoked",0,3,2,{2},Code::CERT_IS_REVOKED);
   validate_case("retained old list",0,3,2,{2},Code::CERT_IS_REVOKED,true);
   validate_case("foreign",0,3,3,{2,5},Code::CRL_BAD_SIGNATURE);
   validate_case("broken link",0,3,1,{7},Code::CRL_BAD_SIGNATURE);
   validate_case("broken CRL",0,3,4,{2},Code::CRL_BAD_SIGNATURE);
   return 0;
}

static int linked_lists(ExplicitPolicy& policy, const std::string& file) {
   using Code = Botan::Certificate_Status_Code;
   const auto at = std::chrono::system_clock::from_time_t(1797897600);
   std::ifstream input(file);
   std::string line;
   size_t profiles = 0;
   while(std::getline(input, line)) {
      const auto row = split(line);
      check(row.size() == 37, "Invalid linked CRL record");
      const auto pinned = cert(row[0]);
      const auto replacement = cert(row[1]);
      const auto leaf = cert(row[2]);
      auto expect = [&](const char* label, std::initializer_list<size_t> supplied, Code wanted, bool linked = true) {
         Botan::Certificate_Store_In_Memory store(pinned);
         for(const auto index : supplied) {
            store.add_crl(crl(row.at(index)));
         }
         std::vector<Botan::X509_Certificate> path{leaf};
         if(linked) {
            path.push_back(replacement);
         }
         const auto result = Botan::x509_path_validate(path, policy, store, "", Botan::Usage_Type::UNSPECIFIED, at);
         if(result.result() != wanted) {
            throw std::runtime_error(std::string(label) + ": " + result.result_string());
         }
      };
      expect("Complete conflict", {9,10,11}, Code::CRL_CONFLICT);
      expect("Reverse complete conflict", {11,10,9}, Code::CRL_CONFLICT);
      expect("Delta conflict", {3,4,5}, Code::CRL_CONFLICT);
      expect("Reverse delta conflict", {5,4,3}, Code::CRL_CONFLICT);
      expect("Partition delta conflict", {9,10,14,15}, Code::CRL_CONFLICT);
      expect("Reverse partition delta conflict", {15,14,10,9}, Code::CRL_CONFLICT);
      expect("Repeated partition", {9,9,10}, Code::VERIFIED);
      expect("Reverse repeated partition", {10,9,9}, Code::VERIFIED);
      expect("Repeated release", {35,36,36}, Code::VERIFIED);
      expect("Reverse repeated release", {36,36,35}, Code::VERIFIED);
      expect("Reverse wrong signing key", {16,3}, Code::CRL_INVALID_DELTA);
      expect("Original issuer", {18}, Code::VERIFIED, false);
      expect("Missing rollover certificate", {3}, Code::CRL_BAD_SIGNATURE, false);
      expect("Replacement complete list", {3}, Code::VERIFIED);
      expect("Replacement delta revocation", {3,4}, Code::CERT_IS_REVOKED);
      expect("Replacement delta revokes signer", {3,5}, Code::CRL_SIGNER_REVOKED);
      expect("Complete list revokes signer", {6}, Code::CRL_SIGNER_REVOKED);
      expect("Replacement hold release", {7,8}, Code::VERIFIED);
      expect("Replacement hold", {7}, Code::CERT_IS_REVOKED);
      expect("Wrong signing key", {3,16}, Code::CRL_INVALID_DELTA);
      expect("Old-key delta cannot clear hold", {7,17}, Code::CERT_IS_REVOKED);
      expect("Complementary replacement lists", {9,10}, Code::VERIFIED);
      expect("Incomplete reasons", {9}, Code::NO_REVOCATION_DATA);
      expect("Partitioned leaf revocation", {11,10}, Code::CERT_IS_REVOKED);
      expect("Partitioned signer revocation", {12,10}, Code::CRL_SIGNER_REVOKED);
      expect("Partitioned delta leaf", {9,10,14}, Code::CERT_IS_REVOKED);
      expect("Partitioned delta signer", {9,10,15}, Code::CRL_SIGNER_REVOKED);
      expect("No stale fallback for revoked link", {18,6}, Code::CRL_SIGNER_REVOKED);
      expect("No stale fallback for delta-revoked link", {18,3,5}, Code::CRL_SIGNER_REVOKED);
      expect("Older complete list plus new delta", {18,3,4}, Code::CERT_IS_REVOKED);
      expect("Other partition delta", {9,10,13}, Code::CERT_IS_REVOKED);
      expect("Original CA revokes signer", {3,19}, Code::CRL_SIGNER_REVOKED);
      expect("Original delta revokes signer", {3,18,20}, Code::CRL_SIGNER_REVOKED);
      expect("User-only scope lacks signer coverage", {21}, Code::CRL_BAD_SIGNATURE);
      expect("CA-only scope excludes leaf", {22}, Code::NO_REVOCATION_DATA);
      expect("Wrong key release", {7,23}, Code::CRL_INVALID_DELTA);
      expect("Other partition cannot clear hold", {7,24}, Code::CERT_IS_REVOKED);
      expect("Wrong authority cannot release hold", {7,25}, Code::CERT_IS_REVOKED);
      expect("Permanent revocation cannot be removed", {6,26}, Code::CRL_SIGNER_REVOKED);
      expect("Partitioned delta alone", {9,27}, Code::NO_REVOCATION_DATA);
      expect("Earlier original signer revocation", {3,28}, Code::CRL_SIGNER_REVOKED);
      expect("Permanent leaf revocation cannot be cleared", {29,26}, Code::CRL_INVALID_DELTA);
      expect("Partitioned hold release", {9,31,30}, Code::VERIFIED);
      expect("Cross-key partitioned hold release", {9,31,32}, Code::CRL_INVALID_DELTA);
      expect("Second partition signer on hold", {9,10,34}, Code::CRL_SIGNER_REVOKED);
      expect("Complete signer hold", {35}, Code::CRL_SIGNER_REVOKED);
      expect("Signer hold release", {35,36}, Code::VERIFIED);
      expect("Original list cannot mask failed delta", {18,3,16}, Code::CRL_INVALID_DELTA);
      expect("Second partition CA revocation", {9,10,33}, Code::CRL_SIGNER_REVOKED);
      ++profiles;
   }
   check(profiles == 20, "Incorrect rollover profile inventory");
   std::cout << profiles << " profiles passed 49 native linked-signer checks each\n";
   return 0;
}


static int named_rollover(ExplicitPolicy& policy, const std::string& file, bool controls) {
   using Code = Botan::Certificate_Status_Code;
   const auto at = std::chrono::system_clock::from_time_t(1797897600);
   std::ifstream input(file);
   std::string line;
   size_t profiles = 0;
   size_t checks = 0;
   while(std::getline(input, line)) {
      const auto row = split(line);
      check(row.size() == (controls ? 21 : 40), "Invalid named rollover record");
      const auto anchor = cert(row[0]);
      auto validate = [&](const char* label, size_t leaf, std::initializer_list<size_t> candidates,
                          std::initializer_list<size_t> evidence, Code expected) {
         Botan::Certificate_Store_In_Memory store(anchor);
         std::vector<Botan::X509_Certificate> path{cert(row.at(leaf))};
         for(auto index : candidates) {
            path.push_back(cert(row.at(index)));
         }
         for(auto index : evidence) {
            store.add_crl(crl(row.at(index)));
         }
         const auto result = Botan::x509_path_validate(path, policy, store, "", Botan::Usage_Type::UNSPECIFIED, at);
         if(result.result() != expected) {
            throw std::runtime_error(std::string(label) + ": " + result.result_string());
         }
         ++checks;
      };
      if(controls) {
         // Decode separately so a malformed support list cannot satisfy a negative case.
         const auto link_status = crl(row.at(7));
         const auto signer_status = crl(row.at(8));
         for(size_t index = 9; index <= 20; ++index) {
            Botan::Certificate_Store_In_Memory store(anchor);
            store.add_crl(link_status);
            store.add_crl(signer_status);
            if(index == 20) {
               store.add_crl(crl(row.at(19)));
            }
            const bool malformed = index <= 13 || index == 15 || index == 16 || index == 20;
            try {
               store.add_crl(crl(row.at(index)));
            } catch(const Botan::Decoding_Error&) {
               if(!malformed) {
                  throw;
               }
               ++checks;
               continue;
            }
            const std::vector<Botan::X509_Certificate> path{cert(row[3]), cert(row[1]), cert(row[4])};
            const auto result = Botan::x509_path_validate(path, policy, store, "", Botan::Usage_Type::UNSPECIFIED, at);
            const auto expected = (index == 14 || index == 18) ? Code::CERT_IS_REVOKED : Code::VERIFIED;
            if(malformed ? (result.result() == Code::VERIFIED || result.result() == Code::CERT_IS_REVOKED)
                         : result.result() != expected) {
               throw std::runtime_error("Issuer record " + std::to_string(index) + ": " + result.result_string());
            }
            ++checks;
         }
         ++profiles;
         continue;
      }
      validate("Named complete", 2, {1}, {7,11}, Code::VERIFIED);
      validate("Named complete revoked", 2, {1}, {7,12}, Code::CERT_IS_REVOKED);
      validate("Named delta revoked", 2, {1}, {7,11,13}, Code::CERT_IS_REVOKED);
      validate("Named replacement reasons", 2, {1}, {7,14,15}, Code::VERIFIED);
      validate("Only one partition", 2, {1}, {7,14}, Code::NO_REVOCATION_DATA);
      validate("Missing signer status", 2, {1}, {11}, Code::NO_REVOCATION_DATA);
      validate("Signer status wrong DP", 2, {1}, {17,11}, Code::NO_REVOCATION_DATA);
      validate("Leaf wrong DP", 2, {1}, {7,16}, Code::NO_REVOCATION_DATA);
      validate("No replacement", 2, {}, {7,11}, Code::CRL_BAD_SIGNATURE);
      validate("Revoked replacement", 2, {1}, {8,11}, Code::CRL_SIGNER_REVOKED);
      validate("Delta revoked replacement", 2, {1}, {7,29,11}, Code::CRL_SIGNER_REVOKED);
      validate("Indirect conflict", 3, {1,4}, {7,9,18,19}, Code::CRL_CONFLICT);
      validate("Reverse indirect conflict", 3, {1,4}, {19,18,9,7}, Code::CRL_CONFLICT);
      validate("Indirect delta conflict", 3, {1,4}, {7,9,18,21,22}, Code::CRL_CONFLICT);
      validate("Reverse indirect delta conflict", 3, {1,4}, {22,21,18,9,7}, Code::CRL_CONFLICT);
      validate("Indirect partition conflict", 3, {1,4}, {7,9,25,26,27}, Code::CRL_CONFLICT);
      validate("Reverse indirect partition conflict", 3, {1,4}, {27,26,25,9,7}, Code::CRL_CONFLICT);
      validate("Indirect duplicate", 3, {1,4}, {7,9,18,18}, Code::VERIFIED);
      validate("Reverse indirect duplicate", 3, {1,4}, {18,18,9,7}, Code::VERIFIED);
      validate("Unauthenticated alternative", 3, {1,4}, {7,9,18,28}, Code::VERIFIED);
      validate("Reverse unauthenticated alternative", 3, {1,4}, {28,18,9,7}, Code::VERIFIED);
      validate("Indirect complete", 3, {1,4}, {7,9,18}, Code::VERIFIED);
      validate("Indirect complete revoked", 3, {1,4}, {7,9,19}, Code::CERT_IS_REVOKED);
      validate("Other issuer serial collision", 3, {1,4}, {7,9,20}, Code::VERIFIED);
      validate("Indirect delta revoked", 3, {1,4}, {7,9,18,21}, Code::CERT_IS_REVOKED);
      validate("Other issuer delta collision", 3, {1,4}, {7,9,18,22}, Code::VERIFIED);
      validate("Indirect partitioned", 3, {1,4}, {7,9,25,26}, Code::VERIFIED);
      validate("Indirect partitioned revoked", 3, {1,4}, {7,9,27,26}, Code::CERT_IS_REVOKED);
      validate("Indirect missing coverage", 3, {1,4}, {7,9,25}, Code::NO_REVOCATION_DATA);
      validate("No indirect flag", 3, {1,4}, {7,9,23}, Code::NO_REVOCATION_DATA);
      validate("Wrong delegate name", 6, {1,4}, {7,9,18}, Code::NO_REVOCATION_DATA);
      validate("Wrong indirect DP", 3, {1,4}, {7,9,24}, Code::NO_REVOCATION_DATA);
      validate("Missing delegate", 3, {1}, {7,9,18}, Code::CRL_BAD_SIGNATURE);
      validate("Missing link for delegate", 3, {4}, {7,9,18}, Code::CRL_BAD_SIGNATURE);
      validate("Unauthorized key usage", 3, {1,5}, {7,9,18}, Code::CRL_BAD_SIGNATURE);
      validate("Missing delegate status", 3, {1,4}, {7,18}, Code::CRL_BAD_SIGNATURE);
      validate("Missing CA link status", 3, {1,4}, {9,18}, Code::CRL_BAD_SIGNATURE);
      validate("Revoked delegate", 3, {1,4}, {7,10,18}, Code::CRL_BAD_SIGNATURE);
      validate("Delta revoked delegate", 3, {1,4}, {7,9,30,18}, Code::CRL_BAD_SIGNATURE);
      validate("Revoked CA above delegate", 3, {1,4}, {8,9,18}, Code::CRL_BAD_SIGNATURE);
      validate("Wrong indirect key", 3, {1,4}, {7,9,28}, Code::CRL_BAD_SIGNATURE);
      validate("No certificateIssuer defaults to list issuer", 3, {1,4}, {7,9,31}, Code::VERIFIED);
      validate("User scope with independent link status", 2, {1}, {7,32}, Code::VERIFIED);
      validate("User scope missing link coverage", 2, {1}, {32}, Code::NO_REVOCATION_DATA);
      validate("CA scope excludes leaf", 2, {1}, {7,33}, Code::NO_REVOCATION_DATA);
      validate("Inherited matching issuer", 3, {1,4}, {7,9,34}, Code::CERT_IS_REVOKED);
      validate("Inherited unrelated issuer", 3, {1,4}, {7,9,35}, Code::VERIFIED);
      validate("Inherited matching delta issuer", 3, {1,4}, {7,9,18,36}, Code::CERT_IS_REVOKED);
      validate("Inherited unrelated delta issuer", 3, {1,4}, {7,9,18,37}, Code::VERIFIED);
      validate("Other indirect endpoint delta", 3, {1,4}, {7,9,18,38}, Code::VERIFIED);
      validate("Other replacement endpoint delta", 2, {1}, {7,11,39}, Code::VERIFIED);
      ++profiles;
   }
   check(profiles == 20 && checks == (controls ? 240 : 1020), "Wrong named rollover inventory");
   std::cout << checks << " native named rollover checks passed\n";
   return 0;
}

// Authenticate the signed bytes under the expected issuer profile first.
// The three cases are baseline, signed NULL, and a different profile.
static int signed_parameters(const ExplicitPolicy& policy,const std::string& input_file) {
   std::ifstream input(input_file);
   std::array<size_t,4> counts{};
   std::string line;
   while(std::getline(input,line)) {
      std::array<Row,6> batch;
      batch[0]=split(line);
      for(size_t i=1;i<6;i++) {
         check(bool(std::getline(input,line)),"Truncated signed parameter set");
         batch[i]=split(line);
      }
      check(batch[0].size()==4,"Invalid signed parameter row");
      const auto profile=batch[0][0];
      check(profile.size()==1 && profile[0]>='0' && profile[0]<='3',"Unknown profile");
      counts.at(profile[0]-'0')++;
      const auto anchor=cert(batch[1].at(3));
      auto key=policy.public_key_for(anchor);
      check(bool(key),"Decode issuer");
      for(size_t i=0;i<batch.size();i++) {
         const auto& fields=batch[i];
         check(fields.size()==4 && fields[0]==profile && fields[1]==std::to_string(i/2) &&
               fields[2]==std::to_string(i%2),"Unexpected signed parameter layout");
         auto verify=[&](const auto& object) {
            auto raw=key->create_x509_verification_op(anchor.signature_algorithm(),"");
            raw->update(object.tbs_data());
            check(raw->is_valid_signature(object.signature()),"Signed body failed authentication");
            check(object.check_signature(*key)==(i<2),"Incorrect signed profile result");
         };
         if(i%2==0) verify(crl(fields[3]));
         else verify(cert(fields[3]));
      }
   }
   for(auto count:counts) check(count==5,"Incomplete fixture inventory");
   std::cout<<"120 signed controls: 40 accepted, 40 NULL and 40 other-profile identifiers rejected\n";
   return 0;
}

int main(int argc,char** argv) {
   try {
      check(argc==6 || (argc==4 && (std::string(argv[2])=="--signed-parameters" || std::string(argv[2])=="--rotation" || std::string(argv[2])=="--linked-lists" || std::string(argv[2])=="--named-rollover" || std::string(argv[2])=="--issuer-controls")),"Usage: multi-cases.vec (pkix.vec botan-delta.vec policy-cases.vec botan-policy-stress.vec | --signed-parameters signed-parameters.vec | --rotation rotation.vec | --linked-lists linked-lists.vec | --named-rollover named-lists.vec | --issuer-controls issuer-controls.vec)");
      ExplicitPolicy policy(argv[1]);
      if(argc==4 && std::string(argv[2])=="--signed-parameters") return signed_parameters(policy,argv[3]);
      if(argc==4 && (std::string(argv[2])=="--named-rollover" || std::string(argv[2])=="--issuer-controls")) return named_rollover(policy,argv[3],std::string(argv[2])=="--issuer-controls");
      if(argc==4 && std::string(argv[2])=="--linked-lists") return linked_lists(policy,argv[3]);
      if(argc==4) return rotation(policy,argv[3]);
      std::ifstream input(argv[2]);
      std::string line;
      int accepted=0,rejected=0;
      while(std::getline(input,line)) {
         auto f=split(line);
         check(f.size()==7,"Invalid path fixture");
         auto root=cert(f[0]),ca=cert(f[1]),one=cert(f[2]),two=cert(f[3]);
         auto root_crl=crl(f[4]),clean=crl(f[5]),revoked=crl(f[6]);
         std::string detail;
         for(const auto& leaf:{one,two}) {
            if(!validate(policy,root,ca,leaf,root_crl,clean,detail))
               throw std::runtime_error("Valid native Botan path rejected: "+detail);
            accepted++;
         }
         check(!validate(policy,root,ca,two,root_crl,revoked,detail),"Revoked certificate accepted");
         check(!validate(policy,root,ca,cert(tamper(f[2])),root_crl,clean,detail),"Tampered certificate accepted");
         check(!validate(policy,root,ca,one,root_crl,crl(tamper(f[5])),detail),"Tampered CRL accepted");
         check(!validate(policy,two,ca,one,root_crl,clean,detail),"Wrong trust anchor accepted");
         rejected+=4;
      }
      check(accepted==40&&rejected==80,"Wrong native Botan result inventory");
      std::cout<<"Standalone Botan PKIX direct CRL: "<<accepted<<" accepted, "<<rejected<<" rejected\n";
      delta_tests(policy,argv[3]);
      policy_tests(policy,argv[4]);
      stress_tests(policy,argv[5]);
      return 0;
   } catch(const std::exception& e) { std::cerr<<e.what()<<"\n";return 1; }
}
