// Test-only AES-CBC bridge for the explicit PKCS8/PFX interoperability harness.
#include <botan/cipher_mode.h>
#include <botan/secmem.h>
#include <algorithm>
#include <cstddef>
#include <cstdint>

extern "C" __declspec(dllexport) int botan_test_aes_cbc(
    const uint8_t* data, size_t length, const uint8_t* key, const uint8_t* iv,
    int encrypt, uint8_t* out)
{
    try {
        auto cipher=Botan::Cipher_Mode::create_or_throw("AES-256/CBC/NoPadding",
                    encrypt ? Botan::Cipher_Dir::Encryption : Botan::Cipher_Dir::Decryption);
        cipher->set_key(key,32);
        cipher->start(iv,16);
        Botan::secure_vector<uint8_t> value(data,data+length);
        cipher->finish(value);
        if(value.size()!=length) return 0;
        std::copy(value.begin(),value.end(),out);
        return 1;
    } catch(...) {
        return 0;
    }
}
