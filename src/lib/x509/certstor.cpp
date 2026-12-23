/*
* Certificate Store
* (C) 1999-2010,2013 Jack Lloyd
* (C) 2017 Fabian Weissberg, Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/certstor.h>

#include <botan/asn1_time.h>
#include <botan/assert.h>
#include <botan/data_src.h>
#include <botan/pkix_types.h>
#include <botan/x509_ext.h>
#include <botan/internal/filesystem.h>
#include <algorithm>
#include <map>
#include <set>

namespace Botan {

Certificate_Store::~Certificate_Store() = default;

bool Certificate_Store::certificate_known(const X509_Certificate& cert) const {
   return contains(cert);
}

bool Certificate_Store::contains(const X509_Certificate& searching) const {
   for(const auto& cert : find_all_certs(searching.subject_dn(), searching.subject_key_id())) {
      if(cert == searching) {
         return true;
      }
   }

   return false;
}

std::optional<X509_Certificate> Certificate_Store::find_cert(const X509_DN& subject_dn,
                                                             const std::vector<uint8_t>& key_id) const {
   const auto certs = find_all_certs(subject_dn, key_id);

   if(certs.empty()) {
      return std::nullopt;
   }

   // `count` might be greater than 1, but we'll just select the first match
   return certs.front();
}

std::optional<X509_CRL> Certificate_Store::find_crl_for(const X509_Certificate& /*unused*/) const {
   return std::nullopt;
}

std::vector<X509_CRL> Certificate_Store::find_crls_for(const X509_Certificate& subject) const {
   if(auto crl = find_crl_for(subject)) {
      return {*crl};
   }
   return {};
}

class Certificate_Store_In_Memory::Impl final {
   public:
      std::vector<X509_Certificate> m_certs;
      std::set<X509_Certificate::Tag> m_cert_tags;
      std::map<X509_DN, std::vector<size_t>> m_dn_to_indices;
      std::vector<X509_CRL> m_crls;
};

Certificate_Store_In_Memory::Certificate_Store_In_Memory() : m_impl(std::make_unique<Impl>()) {}

Certificate_Store_In_Memory::Certificate_Store_In_Memory(const Certificate_Store_In_Memory& other) :
      m_impl(std::make_unique<Impl>(other.impl())) {}

Certificate_Store_In_Memory::Certificate_Store_In_Memory(Certificate_Store_In_Memory&& other) noexcept = default;

Certificate_Store_In_Memory& Certificate_Store_In_Memory::operator=(Certificate_Store_In_Memory&& other) noexcept =
   default;

Certificate_Store_In_Memory::~Certificate_Store_In_Memory() = default;

Certificate_Store_In_Memory::Impl& Certificate_Store_In_Memory::impl() {
   BOTAN_STATE_CHECK(m_impl != nullptr);
   return *m_impl;
}

const Certificate_Store_In_Memory::Impl& Certificate_Store_In_Memory::impl() const {
   BOTAN_STATE_CHECK(m_impl != nullptr);
   return *m_impl;
}

void Certificate_Store_In_Memory::add_certificate(const X509_Certificate& cert) {
   auto& store = impl();
   const auto tag = cert.tag();
   if(!store.m_cert_tags.contains(tag)) {
      store.m_cert_tags.insert(tag);
      const size_t idx = store.m_certs.size();
      store.m_certs.push_back(cert);
      store.m_dn_to_indices[cert.subject_dn()].push_back(idx);
   }
}

std::vector<X509_DN> Certificate_Store_In_Memory::all_subjects() const {
   const auto& store = impl();
   std::vector<X509_DN> subjects;
   subjects.reserve(store.m_certs.size());
   for(const auto& cert : store.m_certs) {
      subjects.push_back(cert.subject_dn());
   }
   return subjects;
}

std::optional<X509_Certificate> Certificate_Store_In_Memory::find_cert(const X509_DN& subject_dn,
                                                                       const std::vector<uint8_t>& key_id) const {
   const auto& store = impl();
   const auto it = store.m_dn_to_indices.find(subject_dn);
   if(it == store.m_dn_to_indices.end()) {
      return std::nullopt;
   }

   for(const size_t idx : it->second) {
      const auto& cert = store.m_certs[idx];
      BOTAN_ASSERT_NOMSG(cert.subject_dn() == subject_dn);

      if(!key_id.empty()) {
         const std::vector<uint8_t>& skid = cert.subject_key_id();
         if(!skid.empty() && skid != key_id) {  // no match
            continue;
         }
      }

      return cert;
   }

   return std::nullopt;
}

std::vector<X509_Certificate> Certificate_Store_In_Memory::find_all_certs(const X509_DN& subject_dn,
                                                                          const std::vector<uint8_t>& key_id) const {
   const auto& store = impl();
   std::vector<X509_Certificate> matches;

   const auto it = store.m_dn_to_indices.find(subject_dn);
   if(it == store.m_dn_to_indices.end()) {
      return matches;
   }

   for(const size_t idx : it->second) {
      const auto& cert = store.m_certs[idx];
      BOTAN_ASSERT_NOMSG(cert.subject_dn() == subject_dn);

      if(!key_id.empty()) {
         const std::vector<uint8_t>& skid = cert.subject_key_id();
         if(!skid.empty() && skid != key_id) {  // no match
            continue;
         }
      }

      matches.push_back(cert);
   }

   return matches;
}

std::optional<X509_Certificate> Certificate_Store_In_Memory::find_cert_by_pubkey_sha1(
   const std::vector<uint8_t>& key_hash) const {
   if(key_hash.size() != 20) {
      throw Invalid_Argument("Certificate_Store_In_Memory::find_cert_by_pubkey_sha1 invalid hash");
   }

   for(const auto& cert : impl().m_certs) {
      if(key_hash == cert.subject_public_key_bitstring_sha1()) {
         return cert;
      }
   }

   return std::nullopt;
}

std::optional<X509_Certificate> Certificate_Store_In_Memory::find_cert_by_raw_subject_dn_sha256(
   const std::vector<uint8_t>& subject_hash) const {
   if(subject_hash.size() != 32) {
      throw Invalid_Argument("Certificate_Store_In_Memory::find_cert_by_raw_subject_dn_sha256 invalid hash");
   }

   for(const auto& cert : impl().m_certs) {
      if(subject_hash == cert.raw_subject_dn_sha256()) {
         return cert;
      }
   }

   return std::nullopt;
}

std::optional<X509_Certificate> Certificate_Store_In_Memory::find_cert_by_issuer_dn_and_serial_number(
   const X509_DN& issuer_dn, std::span<const uint8_t> serial_number) const {
   for(const auto& cert : impl().m_certs) {
      if(cert.issuer_dn() == issuer_dn && std::ranges::equal(cert.serial_number(), serial_number)) {
         return cert;
      }
   }

   return std::nullopt;
}

void Certificate_Store_In_Memory::add_crl(const X509_CRL& crl) {
   auto& lists = impl().m_crls;
   // Keep independent scopes and complete/delta pairs, and retain older
   // candidates until the path validator can authenticate the newest list.
   if(std::ranges::any_of(lists, [&](const X509_CRL& previous) {
      return previous.signature_algorithm() == crl.signature_algorithm() &&
             previous.signed_body() == crl.signed_body() && previous.signature() == crl.signature();
   })) {
      return;
   }
   lists.push_back(crl);
}

std::optional<X509_CRL> Certificate_Store_In_Memory::find_crl_for(const X509_Certificate& subject) const {
   std::optional<X509_CRL> newest;
   for(const auto& crl : impl().m_crls) {
      if(crl.issuer_dn() != subject.issuer_dn()) {
         continue;
      }
      if(!subject.authority_key_id().empty() && !crl.authority_key_id().empty() &&
         subject.authority_key_id() != crl.authority_key_id()) {
         continue;
      }
      if(!newest || newest->this_update() <= crl.this_update()) {
         newest = crl;
      }
   }
   return newest;
}

std::vector<X509_CRL> Certificate_Store_In_Memory::find_crls_for(const X509_Certificate& subject) const {
   std::vector<X509_CRL> candidates;
   for(const auto& crl : impl().m_crls) {
      if(!crl.has_matching_distribution_point(subject)) {
         continue;
      }
      const auto* idp = crl.extensions().get_extension_object_as<Cert_Extension::CRL_Issuing_Distribution_Point>();
      if((!idp || !idp->indirect_crl()) && !subject.authority_key_id().empty() &&
         !crl.authority_key_id().empty() && subject.authority_key_id() != crl.authority_key_id()) {
         continue;
      }
      candidates.push_back(crl);
   }
   return candidates;
}

bool Certificate_Store_In_Memory::contains(const X509_Certificate& cert) const {
   return impl().m_cert_tags.contains(cert.tag());
}

Certificate_Store_In_Memory::Certificate_Store_In_Memory(const X509_Certificate& cert) : Certificate_Store_In_Memory() {
   add_certificate(cert);
}

Certificate_Store_In_Memory::Certificate_Store_In_Memory(const X509_Certificate& cert, const X509_CRL& crl) :
      Certificate_Store_In_Memory() {
   add_certificate(cert);
   add_crl(crl);
}

#if defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)
Certificate_Store_In_Memory::Certificate_Store_In_Memory(std::string_view dir) : Certificate_Store_In_Memory() {
   if(dir.empty()) {
      return;
   }

   std::vector<std::string> maybe_certs = get_files_recursive(dir);

   if(maybe_certs.empty()) {
      maybe_certs.push_back(std::string(dir));
   }

   for(auto&& cert_file : maybe_certs) {
      try {
         DataSource_Stream src(cert_file, true);
         while(!src.end_of_data()) {
            try {
               add_certificate(X509_Certificate(src));
            } catch(std::exception&) {
               // stop searching for other certificate at first exception
               break;
            }
         }
      } catch(std::exception&) {}
   }
}
#endif

}  // namespace Botan
