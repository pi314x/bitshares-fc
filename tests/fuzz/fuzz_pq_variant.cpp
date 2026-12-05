// JSON / variant parsing of PQ public keys and signatures ("<scheme>:<hex>").
#include "fuzz_common.hpp"

#include <fc/variant.hpp>

using namespace fc::pq;

extern "C" int LLVMFuzzerTestOneInput( const uint8_t* data, size_t size )
{
   fuzz::quiet_logging();
   const std::string str( reinterpret_cast<const char*>( data ), size );
   try
   {
      public_key pk;
      fc::from_variant( fc::variant( str ), pk, 2 );
      fc::variant back;
      fc::to_variant( pk, back, 2 );
      fuzz::require( back.as_string().size() == str.size(), "public key variant round trip" );
   }
   catch( const fc::exception& ) {}
   try
   {
      signature sig;
      fc::from_variant( fc::variant( str ), sig, 2 );
   }
   catch( const fc::exception& ) {}
   return 0;
}
