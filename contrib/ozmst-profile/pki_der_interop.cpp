#include <botan/asn1_obj.h>
#include <botan/ber_dec.h>
#include <botan/der_enc.h>
#include <botan/hex.h>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

static std::vector<uint8_t> round_trip(std::span<const uint8_t> input, size_t depth)
{
   if(depth>32) throw std::runtime_error("DER nesting limit");
   Botan::BER_Decoder decoder(input,Botan::BER_Decoder::Limits::DER());
   std::vector<uint8_t> result;
   Botan::DER_Encoder encoder(result);
   for(auto item=decoder.get_next_object();item.is_set();item=decoder.get_next_object()) {
      if((static_cast<uint32_t>(item.class_tag()) & static_cast<uint32_t>(Botan::ASN1_Class::Constructed))!=0) {
         const auto children=round_trip(item.data(),depth+1);
         encoder.add_object(item.type_tag(),item.class_tag(),children);
      } else {
         encoder.add_object(item.type_tag(),item.class_tag(),item.data());
      }
   }
   decoder.verify_end();
   return result;
}

int main(int argc,char** argv)
{
   if(argc!=2) return 1;
   std::ifstream file(argv[1]);
   if(!file) return 1;
   size_t count=0;
   std::string line;
   while(std::getline(file,line)) {
      if(!line.empty() && line.back()=='\r') line.pop_back();
      const auto sep=line.find('|');
      if(sep==std::string::npos) return 1;
      const auto data=Botan::hex_decode(line.substr(sep+1));
      if(round_trip(data,0)!=data) return 1;
      ++count;
   }
   std::cout<<"Botan recursive DER round trips: "<<count<<"\n";
   return count==180 ? 0 : 1;
}
