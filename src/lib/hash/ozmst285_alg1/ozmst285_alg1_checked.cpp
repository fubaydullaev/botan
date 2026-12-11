/* Botan is released under the Simplified BSD License (see license.txt) */
#include <botan/internal/ozmst285_alg1_checked.h>
#include <botan/internal/ozmst285_alg1_key.h>
#include <botan/internal/ozmst285_alg1.h>
namespace Botan {
std::unique_ptr<HashFunction> make_ozmst285_alg1_functional_hash(
   std::span<const uint8_t> key,std::span<const uint8_t> compression) {
   if(key.size()!=32)throw Invalid_Argument("Expected 32-byte key");
   secure_vector<uint8_t> saved(key.begin(),key.end());
   if(!inspect_ozmst285_alg1_key(saved,OZMST285_Alg1_Key_Width::Bytes256).functional_valid())
      throw Invalid_Argument("Key fails functional mixing policy");
   return std::make_unique<OZMST285_Alg1_256>(saved,compression,OZMST285_Alg1_R_Source::Clause_SecondByte);
}
}
