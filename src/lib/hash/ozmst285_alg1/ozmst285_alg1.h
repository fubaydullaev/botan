/*
* O‘zMSt 285 algorithm 1, 256-bit explicit-parameter prototype
* Botan is released under the Simplified BSD License (see license.txt)
*/
#ifndef BOTAN_OZMST285_ALG1_H_
#define BOTAN_OZMST285_ALG1_H_
#include <botan/hash.h>
#include <array>

namespace Botan {
enum class OZMST285_Alg1_R_Source { AnnexA_FirstByte=1, Clause_SecondByte=2 };
/** Row-major Annex A layout. No production parameter OID is selected. */
class OZMST285_Alg1_256 final : public HashFunction {
   public:
      OZMST285_Alg1_256(std::span<const uint8_t> key, std::span<const uint8_t> compression);
      OZMST285_Alg1_256(std::span<const uint8_t> key, std::span<const uint8_t> compression,
                       OZMST285_Alg1_R_Source source);
      OZMST285_Alg1_R_Source r_source() const { return m_r_source; }
      ~OZMST285_Alg1_256() override;
      std::string name() const override { return m_r_source == OZMST285_Alg1_R_Source::AnnexA_FirstByte ? "OZMST285-ALG1-256-EXPLICIT" : "OZMST285-ALG1-256-CLAUSE-SECOND-R"; }
      size_t output_length() const override { return 32; }
      size_t hash_block_size() const override { return 32; }
      size_t security_level() const override { return 0; }
      std::unique_ptr<HashFunction> new_object() const override {
         return std::make_unique<OZMST285_Alg1_256>(m_key, m_compression, m_r_source);
      }
      std::unique_ptr<HashFunction> copy_state() const override {
         return std::make_unique<OZMST285_Alg1_256>(*this);
      }
      void clear() override;
   private:
      void add_data(std::span<const uint8_t> input) override;
      void final_result(std::span<uint8_t> output) override;
      void absorb(const uint8_t block[32]);
      std::array<uint8_t, 32> m_key{}, m_state{}, m_round_key{}, m_checksum{}, m_bit_length{}, m_pending{};
      std::array<uint8_t, 256> m_compression{};
      OZMST285_Alg1_R_Source m_r_source;
      size_t m_pending_length = 0;
      bool m_seeded = false;
};
}  // namespace Botan
#endif
