/* Independent nibble arithmetic port; no runtime OpenSSL dependency.
 * Botan is released under the Simplified BSD License (see license.txt)
 */
#include <botan/internal/ozmst285_alg1_128.h>
#include <botan/mem_ops.h>
#include <botan/exceptn.h>
#include <algorithm>
#include <cstring>
namespace Botan {
namespace {
static unsigned int inverse(unsigned int value)
{
    unsigned int result = 1, i;
    for (i = 0; i < 3; ++i)
        result = (result * (2u - value * result)) & 15u;
    return result;
}

static unsigned int sum(const unsigned char state[32])
{
    unsigned int result = 0, i;
    for (i = 0; i < 32; ++i)
        result += state[i];
    return result & 15u;
}

static unsigned int product(const unsigned char state[32], unsigned int other_sum)
{
    unsigned int result = 1, i;
    for (i = 0; i < 32; ++i)
        result = (result * (state[i] | 1u)) & 15u;
    if (result == ((other_sum + 1u) & 15u)
        || result == ((0u - other_sum - 1u) & 15u))
        result = (result + 10u) & 15u;
    return result;
}

static void first_power(const unsigned char state[32], const unsigned char other[32],
                        unsigned int other_sum, unsigned int k, unsigned int r,
                        unsigned char out[32])
{
    unsigned int i, a, b;
    for (i = 0; i < 32; ++i) {
        a = (other_sum | 1u) + 2u * other[i];
        b = k + (r - 2u) * state[i];
        out[i] = static_cast<unsigned char>((0u - a * state[i] * inverse(b)) & 15u);
    }
}

static void next_powers(const unsigned char state[32], const unsigned char other[32],
                        unsigned int other_sum, unsigned int k, unsigned int r,
                        unsigned char out[32])
{
    unsigned int i, a, b, value;
    for (i = 0; i < 32; ++i) {
        a = ((other_sum | 1u) + 2u * other[i]) & 15u;
        b = (k - 2u * state[i]) & 15u;
        value = (0u - a * state[i] * inverse(b + r * state[i])) & 15u;
        if (value == 0)
            value = (a + b) & 15u;
        out[i] = static_cast<unsigned char>((0u - a * value * inverse(b + r * value)) & 15u);
    }
}

static void add_pair(unsigned char state[32], unsigned char other[32], unsigned int r)
{
    unsigned char first[32], second[32];
    unsigned int j1 = sum(state), jn1 = sum(other);
    unsigned int k1 = product(state, jn1), kn1 = product(other, j1);
    unsigned int j2, jn2, k2, kn2;

    first_power(state, other, jn1, k1, r, first);
    first_power(other, state, j1, kn1, r, second);
    j2 = sum(first);
    jn2 = sum(second);
    k2 = product(first, jn2);
    kn2 = product(second, j2);
    next_powers(first, second, (jn1 + jn2) & 15u, (k1 * k2) & 15u, r, state);
    next_powers(second, first, (j1 + j2) & 15u, (kn1 * kn2) & 15u, r, other);
    secure_scrub_memory(first, sizeof(first));
    secure_scrub_memory(second, sizeof(second));
}

static void compress(unsigned char state[32], const unsigned char other[32])
{
    unsigned int i;
    for (i = 0; i < 32; ++i) state[i] ^= other[i];
}

static void mix(unsigned char state[32], const unsigned char key[32])
{
    unsigned char out[32];
    int half, row, col, i, total, key_sum, state_sum;
    for (half = 0; half < 8; half += 4) {
        for (col = 0; col < 4; ++col) {
            key_sum = state_sum = 0;
            for (i = 0; i < 4; ++i) {
                key_sum += key[i * 8 + col + half];
                state_sum += state[i * 8 + col + half];
            }
            for (row = 0; row < 4; ++row) {
                int index = row * 8 + col + half;
                total = state[index] * key_sum;
                if (row == col) {
                    for (i = 0; i < 4; ++i)
                        if (i != col)
                            total -= state[i * 8 + i + half] * key[i * 8 + col + half];
                } else {
                    total += key[index] * state_sum;
                    for (i = 0; i < 4; ++i)
                        if (i != row && i != col)
                            total -= state[row * 8 + i + half] * key[i * 8 + col + half];
                }
                out[index] = static_cast<unsigned char>(static_cast<unsigned int>(total) & 15u);
            }
        }
    }
    memcpy(state, out, sizeof(out));
    secure_scrub_memory(out, sizeof(out));
}

static void shift(unsigned char state[32], int key)
{
    unsigned char rows[32], out[32];
    int row, col, amount;
    for (row = 0; row < 4; ++row)
        for (col = 0; col < 8; ++col)
            rows[row * 8 + (col + (key ? 4 - row : row + 1)) % 8] = state[row * 8 + col];
    for (row = 0; row < 4; ++row) {
        for (col = 0; col < 8; ++col) {
            amount = key ? (col % 4 == 0 ? 0 : col % 4 - 4) : col % 4 + 1;
            out[((row + amount + 4) % 4) * 8 + col] = rows[row * 8 + col];
        }
    }
    memcpy(state, out, sizeof(out));
    secure_scrub_memory(rows, sizeof(rows)); secure_scrub_memory(out, sizeof(out));
}

static void process(unsigned char state[32], const unsigned char block[32],
                    unsigned char round_key[32], const unsigned char key[32],
                    unsigned int r)
{
    unsigned char other[32];
    unsigned int round, i;
    memcpy(other, block, 32);
    add_pair(state, other, r);
    compress(state, other);
    for (round = 1; round <= 10; ++round) {
        mix(state, round_key);
        add_pair(state, round_key, r);
        shift(state, 0);
        shift(round_key, 1);
        if (round == 8) {
            memcpy(other, block, 32);
            add_pair(state, other, r);
            compress(state, other);
        } else {
            add_pair(state, round_key, r);
        }
        for (i = 0; i < 32; ++i) {
            if (round_key[i] == 0 && (key[i] & 1) == 0)
                round_key[i] = 2;
            else if ((round_key[i] & 1) != (key[i] & 1))
                round_key[i] = static_cast<unsigned char>((round_key[i] - 1u) & 15u);
        }
        if (round == 9) {
            memcpy(other, block, 32);
            add_pair(state, other, r);
            compress(state, other);
        }
    }
    secure_scrub_memory(other, sizeof(other));
}


static void unpack(const unsigned char in[16], unsigned char out[32])
{
    unsigned int i;
    for (i = 0; i < 16; ++i) { out[2*i] = in[i] >> 4; out[2*i+1] = in[i] & 15u; }
}
static void pack(const unsigned char in[32], unsigned char out[16])
{
    unsigned int i;
    for (i = 0; i < 16; ++i) out[i] = static_cast<unsigned char>((in[2*i] << 4) | in[2*i+1]);
}
}
secure_vector<uint8_t> ozmst285_alg1_128_transform(
   std::span<const uint8_t> state,std::span<const uint8_t> block,
   std::span<const uint8_t> round_key,std::span<const uint8_t> original_key) {
   if(state.size()!=16 || block.size()!=16 || round_key.size()!=16 || original_key.size()!=16) {
      throw Invalid_Argument("Expected 16 packed bytes");
   }
   secure_vector<uint8_t> scratch(128),result(32);
   auto* h=scratch.data();auto* n=h+32;auto* ke=n+32;auto* key=ke+32;
   unpack(state.data(),h);unpack(block.data(),n);unpack(round_key.data(),ke);unpack(original_key.data(),key);
   const auto r=key[1];
   if((r&1u)!=0 || r<4 || r>10)throw Invalid_Argument("Invalid second-nibble R");
   process(h,n,ke,key,r);pack(h,result.data());pack(ke,result.data()+16);return result;
}


secure_vector<uint8_t> ozmst285_alg1_128_digest_framed(
   std::span<const uint8_t> message, std::span<const uint8_t> trailers,
   std::span<const uint8_t> original_key) {
   if(original_key.size()!=16 || (trailers.size()!=32 && trailers.size()!=64)) {
      throw Invalid_Argument("Explicit 16-byte key and 32- or 64-byte trailers required");
   }
   secure_vector<uint8_t> working(32), block(16);
   bool seeded=false;
   auto absorb = [&](std::span<const uint8_t> next) {
      if(!seeded) {
         std::copy(next.begin(),next.end(),working.begin());
         std::copy(original_key.begin(),original_key.end(),working.begin()+16);
         seeded=true;
      } else {
         auto state=std::span<const uint8_t>(working);
         working=ozmst285_alg1_128_transform(state.first(16),next,state.subspan(16),original_key);
      }
   };
   while(!message.empty()) {
      const size_t take=std::min<size_t>(16,message.size());
      std::fill(block.begin(),block.end(),0);
      std::copy_n(message.begin(),take,block.begin());
      absorb(block);
      message=message.subspan(take);
   }
   while(!trailers.empty()) {
      absorb(trailers.first(16));
      trailers=trailers.subspan(16);
   }
   return secure_vector<uint8_t>(working.begin(),working.begin()+16);
}

}
