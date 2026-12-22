#include <botan/hex.h>
#include <botan/internal/ozmst285.h>
#include <algorithm>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

int main(int argc, char** argv)
{
   if(argc != 2 && argc != 3) return 1;
   std::ifstream file(argv[1]);
   if(!file) return 1;
   Botan::GOST_28147_89_Params params("R3411_CryptoPro");
   std::vector<uint8_t> table(128);
   for(size_t r=0; r<8; ++r)
      for(size_t c=0; c<16; ++c) table[16*r+c] = params.sbox_entry(r,c);
   const auto previous = Botan::hex_decode("3f25bc1fbbce27ca10fb1958f319473ae7e17482c3b53ecf47a7e2de8aabe4c8");
   std::string line;
   size_t count = 0;
   while(std::getline(file,line)) {
      if(line.starts_with("#")) continue;
      if(!line.empty() && line.back()=='\r') line.pop_back();
      auto sep = line.find('|');
      if(sep == std::string::npos) return 1;
      auto input = line.substr(0,sep);
      std::vector<uint8_t> data;
      if(input == "pattern:100000") {
         data.resize(100000);
         for(size_t i=0; i<data.size(); ++i) data[i] = static_cast<uint8_t>(31*i+7);
      } else {
         data = Botan::hex_decode(input);
      }
      const auto expected = Botan::hex_decode(line.substr(sep+1));
      for(bool mode : {false,true}) {
         Botan::OZMST285_Alg2_Explicit digest(table,mode);
         for(size_t i=0; i<data.size(); i+=97)
            digest.update(std::span(data).subspan(i,std::min(size_t(97),data.size()-i)));
         auto actual = digest.final();
         const auto& want = mode && data.empty() ? previous : expected;
         if(!std::equal(actual.begin(),actual.end(),want.begin(),want.end())) return 1;
      }
      ++count;
   }
   if(count != (argc == 3 ? std::stoul(argv[2]) : 11)) return 1;
   std::cout << "Botan: " << count << " legacy and " << count << " original-policy cases passed\n";
}
