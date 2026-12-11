/*
* O‘zMSt 285 algorithm 1, 256-bit explicit-parameter prototype
* Arithmetic shared with our independently written ozmstprov implementation.
* Botan is released under the Simplified BSD License (see license.txt)
*/
#include <botan/internal/ozmst285_alg1.h>
#include <botan/exceptn.h>
#include <botan/mem_ops.h>
#include <algorithm>
#include <cstring>

namespace Botan {
namespace {
static unsigned int inverse(unsigned int value)
{
    unsigned int result = 1, i;
    for (i = 0; i < 3; ++i)
        result = (result * (2u - value * result)) & 255u;
    return result;
}

static unsigned int sum(const unsigned char state[32])
{
    unsigned int result = 0, i;
    for (i = 0; i < 32; ++i)
        result += state[i];
    return result & 255u;
}

static unsigned int product(const unsigned char state[32], unsigned int other_sum)
{
    unsigned int result = 1, i;
    for (i = 0; i < 32; ++i)
        result = (result * (state[i] | 1u)) & 255u;
    if (result == ((other_sum + 1u) & 255u)
        || result == ((0u - other_sum - 1u) & 255u))
        result = (result + 10u) & 255u;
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
        out[i] = static_cast<unsigned char>(0u - a * state[i] * inverse(b));
    }
}

static void next_powers(const unsigned char state[32], const unsigned char other[32],
                        unsigned int other_sum, unsigned int k, unsigned int r,
                        unsigned char out[32])
{
    unsigned int i, a, b, value;
    for (i = 0; i < 32; ++i) {
        a = ((other_sum | 1u) + 2u * other[i]) & 255u;
        b = (k - 2u * state[i]) & 255u;
        value = (0u - a * state[i] * inverse(b + r * state[i])) & 255u;
        if (value == 0)
            value = (a + b) & 255u;
        out[i] = static_cast<unsigned char>(0u - a * value * inverse(b + r * value));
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
    next_powers(first, second, (jn1 + jn2) & 255u, (k1 * k2) & 255u, r, state);
    next_powers(second, first, (j1 + j2) & 255u, (kn1 * kn2) & 255u, r, other);
    secure_scrub_memory(first, sizeof(first));
    secure_scrub_memory(second, sizeof(second));
}

static void compress(unsigned char state[32], const unsigned char other[32],
                     const unsigned char table[256])
{
    unsigned int i;
    for (i = 0; i < 32; ++i)
        state[i] = static_cast<unsigned char>((table[state[i]] << 4) | table[other[i]]);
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
                out[index] = static_cast<unsigned char>(total);
            }
        }
    }
    memcpy(state, out, sizeof(out));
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
}

static void alg1_process_block(unsigned char state[32], const unsigned char block[32],
                    unsigned char round_key[32], const unsigned char key[32],
                    const unsigned char table[256], unsigned int r)
{
    unsigned char other[32];
    unsigned int round, i;
    memcpy(other, block, 32);
    add_pair(state, other, r);
    compress(state, other, table);
    for (round = 1; round <= 10; ++round) {
        mix(state, round_key);
        add_pair(state, round_key, r);
        shift(state, 0);
        shift(round_key, 1);
        if (round == 8) {
            memcpy(other, block, 32);
            add_pair(state, other, r);
            compress(state, other, table);
        } else {
            add_pair(state, round_key, r);
        }
        for (i = 0; i < 32; ++i) {
            if (round_key[i] == 0 && (key[i] & 1) == 0)
                round_key[i] = 2;
            else if ((round_key[i] & 1) != (key[i] & 1))
                --round_key[i];
        }
        if (round == 9) {
            memcpy(other, block, 32);
            add_pair(state, other, r);
            compress(state, other, table);
        }
    }
    secure_scrub_memory(other, sizeof(other));
}


}  // namespace

OZMST285_Alg1_256::OZMST285_Alg1_256(std::span<const uint8_t> key, std::span<const uint8_t> compression) :
   OZMST285_Alg1_256(key,compression,OZMST285_Alg1_R_Source::AnnexA_FirstByte) {}
OZMST285_Alg1_256::OZMST285_Alg1_256(std::span<const uint8_t> key, std::span<const uint8_t> compression,
                                   OZMST285_Alg1_R_Source source) : m_r_source(source) {
   if(source != OZMST285_Alg1_R_Source::AnnexA_FirstByte && source != OZMST285_Alg1_R_Source::Clause_SecondByte) {
      throw Invalid_Argument("Explicit OZMST algorithm 1 R source required");
   }
   if(key.size() != 32) { throw Invalid_Argument("OZMST algorithm 1 requires 32 key bytes"); }
   const auto r=key[source == OZMST285_Alg1_R_Source::AnnexA_FirstByte ? 0 : 1];
   if((r & 1) != 0 || (source == OZMST285_Alg1_R_Source::Clause_SecondByte && (r < 10 || r > 120))) {
      throw Invalid_Argument("OZMST algorithm 1 requires a 32-byte key with even R");
   }
   if(compression.size() != 256 || std::any_of(compression.begin(), compression.end(), [](uint8_t x) { return x > 15; })) {
      throw Invalid_Argument("OZMST algorithm 1 requires 256 four-bit compression entries");
   }
   std::copy(key.begin(), key.end(), m_key.begin());
   std::copy(compression.begin(), compression.end(), m_compression.begin());
   clear();
}

OZMST285_Alg1_256::~OZMST285_Alg1_256() {
   clear();
   secure_scrub_memory(m_key.data(), m_key.size());
   secure_scrub_memory(m_round_key.data(), m_round_key.size());
}

void OZMST285_Alg1_256::clear() {
   secure_scrub_memory(m_state.data(), m_state.size());
   secure_scrub_memory(m_checksum.data(), m_checksum.size());
   secure_scrub_memory(m_bit_length.data(), m_bit_length.size());
   secure_scrub_memory(m_pending.data(), m_pending.size());
   m_round_key = m_key;
   m_pending_length = 0;
   m_seeded = false;
}

void OZMST285_Alg1_256::absorb(const uint8_t block[32]) {
   unsigned int carry = 0;
   for(size_t i = 32; i > 0; --i) {
      const unsigned int added = m_checksum[i - 1] + block[i - 1] + carry;
      m_checksum[i - 1] = static_cast<uint8_t>(added);
      carry = added >> 8;
   }
   if(m_seeded) {
      alg1_process_block(m_state.data(), block, m_round_key.data(), m_key.data(), m_compression.data(), m_key[m_r_source == OZMST285_Alg1_R_Source::AnnexA_FirstByte ? 0 : 1]);
   } else {
      std::copy_n(block, 32, m_state.begin());
      m_seeded = true;
   }
}

void OZMST285_Alg1_256::add_data(std::span<const uint8_t> input) {
   std::array<uint8_t, 32> length{};
   size_t value = input.size();
   for(size_t i = 32; i > 0 && value != 0; --i) {
      length[i - 1] = static_cast<uint8_t>(value);
      value >>= 8;
   }
   unsigned int carry = 0;
   for(size_t i = 32; i > 0; --i) {
      const unsigned int bits = length[i - 1] * 8U + carry;
      length[i - 1] = static_cast<uint8_t>(bits);
      carry = bits >> 8;
   }
   carry = 0;
   for(size_t i = 32; i > 0; --i) {
      const unsigned int added = m_bit_length[i - 1] + length[i - 1] + carry;
      m_bit_length[i - 1] = static_cast<uint8_t>(added);
      carry = added >> 8;
   }
   while(!input.empty()) {
      const size_t count = std::min(32 - m_pending_length, input.size());
      std::copy_n(input.begin(), count, m_pending.begin() + m_pending_length);
      m_pending_length += count;
      input = input.subspan(count);
      if(m_pending_length == 32) {
         absorb(m_pending.data());
         m_pending_length = 0;
      }
   }
}

void OZMST285_Alg1_256::final_result(std::span<uint8_t> output) {
   if(m_pending_length != 0) {
      std::fill(m_pending.begin() + m_pending_length, m_pending.end(), 0);
      absorb(m_pending.data());
   }
   if(m_seeded) {
      alg1_process_block(m_state.data(), m_bit_length.data(), m_round_key.data(), m_key.data(), m_compression.data(), m_key[m_r_source == OZMST285_Alg1_R_Source::AnnexA_FirstByte ? 0 : 1]);
   } else {
      m_state = m_bit_length;
   }
   alg1_process_block(m_state.data(), m_checksum.data(), m_round_key.data(), m_key.data(), m_compression.data(), m_key[m_r_source == OZMST285_Alg1_R_Source::AnnexA_FirstByte ? 0 : 1]);
   std::copy(m_state.begin(), m_state.end(), output.begin());
   clear();
}
}  // namespace Botan
