/*
* O‘zMSt 285 algorithm 2, Annex C test profile
* Botan is released under the Simplified BSD License (see license.txt)
*/
#ifndef BOTAN_OZMST285_H_
#define BOTAN_OZMST285_H_

#include <botan/hash.h>
#include <botan/internal/gost_3411.h>

namespace Botan {

/** Experimental Annex C profile; this is not the production parameter set A. */
class OZMST285_Alg2_Test final : public HashFunction {
   public:
      OZMST285_Alg2_Test() : m_hash("R3411_94_TestParam", true) {}
      std::string name() const override { return "OZMST285-ALG2-TEST"; }
      size_t output_length() const override { return 32; }
      size_t hash_block_size() const override { return 32; }
      size_t security_level() const override { return m_hash.security_level(); }
      std::unique_ptr<HashFunction> new_object() const override {
         return std::make_unique<OZMST285_Alg2_Test>();
      }
      std::unique_ptr<HashFunction> copy_state() const override {
         return std::make_unique<OZMST285_Alg2_Test>(*this);
      }
      void clear() override { m_hash.clear(); }

   private:
      void add_data(std::span<const uint8_t> input) override { m_hash.update(input); }
      void final_result(std::span<uint8_t> output) override { m_hash.final(output); }
      GOST_34_11 m_hash;
};

/** Internal prototype API for caller-supplied K1..K8 rows. No OID is implied. */
class OZMST285_Alg2_Explicit final : public HashFunction {
   public:
      // Set empty_message_block to false for the legacy E-IMZO two-trailer rule.
      explicit OZMST285_Alg2_Explicit(std::span<const uint8_t> sbox, bool empty_message_block = true) :
            m_hash(sbox, empty_message_block), m_sbox(sbox.begin(), sbox.end()),
            m_empty_message_block(empty_message_block) {}
      std::string name() const override { return "OZMST285-ALG2-EXPLICIT"; }
      size_t output_length() const override { return 32; }
      size_t hash_block_size() const override { return 32; }
      size_t security_level() const override { return 0; }  // No strength claim for an arbitrary table.
      std::unique_ptr<HashFunction> new_object() const override {
         return std::make_unique<OZMST285_Alg2_Explicit>(m_sbox, m_empty_message_block);
      }
      std::unique_ptr<HashFunction> copy_state() const override {
         return std::make_unique<OZMST285_Alg2_Explicit>(*this);
      }
      void clear() override { m_hash.clear(); }

   private:
      void add_data(std::span<const uint8_t> input) override { m_hash.update(input); }
      void final_result(std::span<uint8_t> output) override { m_hash.final(output); }
      GOST_34_11 m_hash;
      std::vector<uint8_t> m_sbox;
      bool m_empty_message_block;
};

}  // namespace Botan
#endif
