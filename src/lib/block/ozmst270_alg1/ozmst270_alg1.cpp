/* O‘zMSt 270 algorithm 1 explicit-session prototype.
* Arithmetic ported from our independently written ozmstprov core; no runtime OpenSSL dependency.
* Botan is released under the Simplified BSD License (see license.txt)
*/
#include <botan/internal/ozmst270_alg1.h>
#include <botan/internal/ozmst270_alg1_keys.h>
#include <botan/bigint.h>
#include <botan/exceptn.h>
#include <botan/mem_ops.h>
#include <cstring>
#include <algorithm>
namespace Botan {
namespace {
static void phi(const unsigned char a[16], unsigned char out[16])
{
    unsigned int r, c, i, sum;
    for (r = 0; r < 4; ++r) for (c = 0; c < 4; ++c) {
        sum = 0;
        if (r == c) for (i = 0; i < 4; ++i) sum += a[4*i+c];
        else sum = 0u - a[4*r+c];
        out[4*r+c] = static_cast<uint8_t>(sum);
    }
}

static int dia_inverse(const unsigned char a[16], unsigned char out[16])
{
    unsigned char converted[16], work[4][8], inverse[16];
    unsigned int c, r, j, pivot, factor, inv, k;
    int ok = 0;
    phi(a, converted);
    for (r = 0; r < 4; ++r) for (j = 0; j < 8; ++j)
        work[r][j] = j < 4 ? converted[4*r+j] : static_cast<uint8_t>(r == j-4);
    for (c = 0; c < 4; ++c) {
        for (pivot = c; pivot < 4 && !(work[pivot][c] & 1u); ++pivot) {}
        if (pivot == 4) goto done;
        for (j = 0; j < 8; ++j) {
            unsigned char temp = work[c][j]; work[c][j] = work[pivot][j]; work[pivot][j] = temp;
        }
        inv = 1;
        for (k = 0; k < 7; ++k) inv = (inv * inv * work[c][c]) & 255u;
        for (j = 0; j < 8; ++j) work[c][j] = static_cast<uint8_t>(work[c][j] * inv);
        for (r = 0; r < 4; ++r) if (r != c) {
            factor = work[r][c];
            for (j = 0; j < 8; ++j) work[r][j] = static_cast<uint8_t>(work[r][j] - factor * work[c][j]);
        }
    }
    for (r = 0; r < 4; ++r) for (c = 0; c < 4; ++c) inverse[4*r+c] = work[r][c+4];
    phi(inverse, out); ok = 1;
done:
    secure_scrub_memory(converted,sizeof(converted)); secure_scrub_memory(work,sizeof(work));
    secure_scrub_memory(inverse,sizeof(inverse)); return ok;
}

static void session_matrix(const unsigned char input[10], unsigned char out[16])
{
    unsigned char d[10];
    unsigned int i;
    for (i = 0; i < 10; ++i) d[i] = input[i] == 0 ? 255 : input[i];
    if (!(d[6] & 1u)) --d[6];
    if (!((d[6]+d[0]+d[8]+d[3]+d[5]) & 1u)) --d[8];
    if (!((d[6]+d[1]+d[3]+d[9]+d[4]) & 1u)) --d[9];
    if (!((d[6]+d[2]+d[3]+d[4]+d[7]) & 1u)) --d[7];
    out[0]=d[6]; out[1]=d[0]; out[2]=d[1]; out[3]=d[2];
    out[4]=d[3]; out[5]=d[6]; out[6]=d[3]; out[7]=d[3];
    out[8]=d[4]; out[9]=d[5]; out[10]=d[6]; out[11]=d[4];
    out[12]=d[7]; out[13]=d[8]; out[14]=d[9]; out[15]=d[6];
    secure_scrub_memory(d,sizeof(d));
}

static unsigned int param_multiply(unsigned int x, unsigned int y, unsigned int r)
{
    return (x + y + r*x*y) % 257u;
}
static void substitution(const unsigned char b[4], unsigned char out[256], unsigned char inverse[256])
{
    unsigned int d=b[0]<3 ? 3 : b[0], r=b[1]==0 ? 1 : b[1], l=b[2]==0 ? 1 : b[2];
    unsigned int distance=b[3]==0 ? 1 : b[3], i, bit, x, result, j;
    int delta;
    if (!(d & 1u)) d = d % 4u == 0 ? d-1 : d+1;
    if ((d-1) % 4u == 0) d -= 2;
    for (i = 0; i < 256; ++i) {
        x = (i+l)%256u+1; result = 0;
        for (bit = 8; bit > 0; --bit) {
            result = param_multiply(result,result,r);
            if ((d >> (bit-1)) & 1u) result = param_multiply(result,x,r);
        }
        out[i] = static_cast<uint8_t>(result%256u);
    }
    for (i = 1; i < 256; ++i) {
        delta = static_cast<int>(out[i]) - static_cast<int>(out[i-1]);
        if (out[i] == i || (delta > -8 && delta < 8)) {
            unsigned char temp;
            j = (i+256u-distance)%256u; temp=out[i]; out[i]=out[j]; out[j]=temp;
            distance=(distance+256u-5u)%256u;
        }
    }
    for (i = 0; i < 256; ++i) inverse[out[i]] = static_cast<uint8_t>(i);
}

/* Expanded section 5.4.3 equations, independent of the reference's phi-matrix product. */
static void dia_product(const unsigned char h[16], const unsigned char k[16], unsigned char out[16])
{
    unsigned int r, c, i, sumk, sumh, value;
    for (r = 0; r < 4; ++r) for (c = 0; c < 4; ++c) {
        sumk=0; for (i = 0; i < 4; ++i) sumk += k[4*i+c];
        value = h[4*r+c] * sumk;
        if (r == c) {
            for (i = 0; i < 4; ++i) if (i != r) value -= h[4*i+i]*k[4*i+c];
        } else {
            sumh=0; for (i = 0; i < 4; ++i) sumh += h[4*i+r];
            value += k[4*r+c]*sumh;
            for (i = 0; i < 4; ++i) if (i != r && i != c) value -= h[4*r+i]*k[4*i+c];
        }
        out[4*r+c]=static_cast<uint8_t>(value);
    }
}
static void mix(unsigned char h[32], const unsigned char* matrices)
{
    unsigned char out[32];
    dia_product(h,matrices,out); dia_product(h+16,matrices+16,out+16);
    memcpy(h,out,32); secure_scrub_memory(out,sizeof(out));
}
static void shift_state(unsigned char h[32], int inverse)
{
    unsigned char temp[32], out[32];
    unsigned int r, c;
    for (r = 0; r < 8; ++r) for (c = 0; c < 4; ++c)
        temp[4*r+c]= inverse ? h[4*r+(c+r+1u)%4u] : h[4*((r+8u-c-1u)%8u)+c];
    for (r = 0; r < 8; ++r) for (c = 0; c < 4; ++c)
        out[4*r+c]= inverse ? temp[4*((r+c+1u)%8u)+c] : temp[4*r+(c+4u-(r+1u)%4u)%4u];
    memcpy(h,out,32); secure_scrub_memory(temp,sizeof(temp)); secure_scrub_memory(out,sizeof(out));
}

}  // namespace
secure_vector<uint8_t> prepare_ozmst270_alg1_keys(
   std::span<const uint8_t> input, const OZMST270_Alg1_Initial_Hash& hash) {
   if(input.size() != 32 && input.size() != 64) {
      throw Invalid_Argument("Expected 32 or 64 OZMST key bytes");
   }
   if(input.size() == 64) { return secure_vector<uint8_t>(input.begin(),input.end()); }
   if(!hash) { throw Invalid_Argument("Explicit OZMST initial hash required"); }
   secure_vector<uint8_t> result(input.begin(),input.end()), output(32);
   if(hash(std::span<const uint8_t>(result),std::span<uint8_t>(output)) != 32) {
      throw Invalid_Argument("OZMST hash must return exactly 32 bytes");
   }
   result.insert(result.end(),output.begin(),output.end());
   return result;
}
secure_vector<uint8_t> refresh_ozmst270_alg1_keys(
   std::span<const uint8_t> input, const OZMST270_Alg1_Refresh_Hash& hash) {
   if(input.size() != 64) { throw Invalid_Argument("Expected 64 OZMST key bytes"); }
   if(!hash) { throw Invalid_Argument("Explicit OZMST refresh hash required"); }
   secure_vector<uint8_t> result(input.begin(),input.end()), output(32);
   const auto previous = std::span<const uint8_t>(result);
   if(hash(previous.first(32),previous.subspan(32),std::span<uint8_t>(output)) != 32) {
      throw Invalid_Argument("OZMST hash must return exactly 32 bytes");
   }
   std::copy(output.begin(),output.end(),result.begin()+32);
   return result;
}

OZMST270_Alg1::OZMST270_Alg1(OZMST270_Alg1_Schedule schedule) : m_schedule(schedule) {
   if(schedule != OZMST270_Alg1_Schedule::AnnexA_Left83 && schedule != OZMST270_Alg1_Schedule::Clause_Right83) {
      throw Invalid_Argument("Invalid OZMST algorithm 1 schedule interpretation");
   }
}
std::string OZMST270_Alg1::name() const {
   return m_schedule == OZMST270_Alg1_Schedule::AnnexA_Left83 ? "OZMST270-ALG1-ANNEX-A" : "OZMST270-ALG1-CLAUSE";
}
void OZMST270_Alg1::key_schedule(std::span<const uint8_t> key) {
   clear();
   const BigInt k(key.first(32)), f(key.subspan(32,32)), tail(key.subspan(40,24));
   BigInt expanded = k + tail * (BigInt(1) + f * k);
   if(expanded.bits() < 672) { throw Invalid_Argument("OZMST expansion has fewer than 672 significant bits"); }
   expanded >>= expanded.bits()-672;
   auto bytes = expanded.serialize<secure_vector<uint8_t>>(84);
   // State layout: round keys [0,288), S-boxes [288,800), inverses [800,1312),
   // encryption matrices [1312,1344), decryption matrices [1344,1376).
   secure_vector<uint8_t> rotated(84), matrices(32), state(1376);
   substitution(bytes.data()+76,state.data()+288,state.data()+800);
   substitution(bytes.data()+80,state.data()+544,state.data()+1056);
   session_matrix(bytes.data()+44,matrices.data()); session_matrix(bytes.data()+54,matrices.data()+16);
   if(!dia_inverse(matrices.data(),state.data()+1312) || !dia_inverse(matrices.data()+16,state.data()+1360)) {
      throw Invalid_Argument("OZMST noninvertible session matrix");
   }
   std::memcpy(state.data()+1328,matrices.data()+16,16); std::memcpy(state.data()+1344,matrices.data(),16);
   const size_t shift = m_schedule == OZMST270_Alg1_Schedule::AnnexA_Left83 ? 83 : 672-83;
   for(size_t round = 0; round < 9; ++round) {
      std::memcpy(state.data()+32*round,bytes.data(),32);
      for(size_t i = 0; i < 84; ++i) {
         rotated[i] = static_cast<uint8_t>((bytes[(i+shift/8)%84] << (shift%8)) |
                                          (bytes[(i+shift/8+1)%84] >> (8-shift%8)));
      }
      bytes.swap(rotated);
   }
   m_state.swap(state);
}
void OZMST270_Alg1::encrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const {
   assert_key_material_set();
   for(size_t block = 0; block < blocks; ++block) {
      uint8_t h[32]; std::memcpy(h,in,32);
      for(size_t round = 0; round < 8; ++round) {
         for(size_t i = 0; i < 32; ++i) { h[i] ^= m_state[32*round+i]; }
         mix(h,m_state.data()+1312); shift_state(h,0);
         for(auto& byte : h) { byte = m_state[288+256*(round%2)+byte]; }
      }
      for(size_t i = 0; i < 32; ++i) { h[i] ^= m_state[256+i]; }
      mix(h,m_state.data()+1312); std::memcpy(out,h,32); secure_scrub_memory(h,sizeof(h));
      in += 32; out += 32;
   }
}
void OZMST270_Alg1::decrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const {
   assert_key_material_set();
   for(size_t block = 0; block < blocks; ++block) {
      uint8_t h[32]; std::memcpy(h,in,32); mix(h,m_state.data()+1344);
      for(size_t i = 0; i < 32; ++i) { h[i] ^= m_state[256+i]; }
      for(size_t round = 8; round > 0; --round) {
         for(auto& byte : h) { byte = m_state[800+256*((round-1)%2)+byte]; }
         shift_state(h,1); mix(h,m_state.data()+1344);
         for(size_t i = 0; i < 32; ++i) { h[i] ^= m_state[32*(round-1)+i]; }
      }
      std::memcpy(out,h,32); secure_scrub_memory(h,sizeof(h)); in += 32; out += 32;
   }
}
}  // namespace Botan
