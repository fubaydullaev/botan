/* Botan is released under the Simplified BSD License (see license.txt) */
#include <botan/internal/ozmst285_alg1_key.h>
#include <algorithm>
#include <utility>
namespace Botan {
namespace {
size_t key_length(OZMST285_Alg1_Key_Width width) {
   switch(width) {
      case OZMST285_Alg1_Key_Width::Nibbles128:return 16;
      case OZMST285_Alg1_Key_Width::Bytes256:return 32;
      default:throw Invalid_Argument("Explicit element width required");
   }
}
static unsigned int mixing_rank(std::span<const uint8_t> key,unsigned int half)
{
    secure_vector<unsigned long> rows(16);
    secure_vector<unsigned int> h(16),k(16);
    unsigned int basis,r,c,i,column,rank=0,pivot;
    int value,key_sum,state_sum;

    for(r=0;r<4;++r)for(c=0;c<4;++c)k[4*r+c]=key[8*r+half+c]&1u;
    /* Basis-vector application, independent of the Python coefficient assembly. */
    for(basis=0;basis<16;++basis){
        std::fill(h.begin(),h.end(),0);h[basis]=1;
        for(r=0;r<4;++r)for(c=0;c<4;++c){
            key_sum=state_sum=0;
            for(i=0;i<4;++i){key_sum+=(int)k[4*i+c];state_sum+=(int)h[4*i+c];}
            value=(int)h[4*r+c]*key_sum;
            if(r==c){for(i=0;i<4;++i)if(i!=c)value-=(int)(h[4*i+i]*k[4*i+c]);}
            else {
                value+=(int)k[4*r+c]*state_sum;
                for(i=0;i<4;++i)if(i!=r&&i!=c)value-=(int)(h[4*r+i]*k[4*i+c]);
            }
            rows[4*r+c]|=((unsigned long)value&1UL)<<basis;
        }
    }
    for(column=0;column<16;++column){
        unsigned long swap;
        for(pivot=rank;pivot<16 && !(rows[pivot]&(1UL<<column));++pivot){}
        if(pivot==16)continue;
        swap=rows[rank];rows[rank]=rows[pivot];rows[pivot]=swap;
        for(i=rank+1;i<16;++i)if(rows[i]&(1UL<<column))rows[i]^=rows[rank];
        ++rank;
    }
    return rank;
}

}
OZMST285_Alg1_Key_Report inspect_ozmst285_alg1_key(std::span<const uint8_t> key,OZMST285_Alg1_Key_Width width) {
   const size_t length=key_length(width);
   if(key.size()!=length)throw Invalid_Argument("Incorrect packed key length");
   secure_vector<uint8_t> values(32);
   for(size_t i=0;i<32;++i)values[i]=length==32?key[i]:static_cast<uint8_t>((key[i/2]>>((i&1)==0?4:0))&15);
   const unsigned int r=values[1];
   return {(r&1)==0 && (length==16?r>=4 && r<=10:r>=10 && r<=120),mixing_rank(values,0),mixing_rank(values,4)};
}
OZMST285_Alg1_Generated_Key generate_ozmst285_alg1_key(OZMST285_Alg1_Key_Width width,RandomNumberGenerator& rng,size_t max_attempts) {
   const size_t length=key_length(width);
   if(max_attempts<1 || max_attempts>65536)throw Invalid_Argument("Invalid key generation limit");
   secure_vector<uint8_t> candidate(length);
   for(size_t attempt=1;attempt<=max_attempts;++attempt) {
      std::fill(candidate.begin(),candidate.end(),0);rng.randomize(candidate);
      if(length==16)candidate[0]=static_cast<uint8_t>((candidate[0]&240)|(4+2*(candidate[0]&3)));
      else {
         const unsigned int raw=candidate[1];
         if(raw>=224)continue;
         candidate[1]=static_cast<uint8_t>(10+2*(raw%56));
      }
      if(inspect_ozmst285_alg1_key(candidate,width).functional_valid())return {std::move(candidate),attempt};
   }
   throw OZMST285_Alg1_Key_Limit(max_attempts);
}
}
