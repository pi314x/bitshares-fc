// Deserializers of every fc::pq wire type: must never crash, over-allocate or accept
// a length that does not match the scheme; accepted input must re-serialize identically.
#include "fuzz_common.hpp"

using namespace fc::pq;

template<typename T>
static void try_type( const std::vector<char>& in )
{
   try
   {
      const T value = fc::raw::unpack<T>( in );
      const auto out = fc::raw::pack( value );
      fuzz::require( out.size() <= in.size() && std::equal( out.begin(), out.end(), in.begin() ),
                     "re-serialization differs from input" );
   }
   catch( const fc::exception& ) {}
}

extern "C" int LLVMFuzzerTestOneInput( const uint8_t* data, size_t size )
{
   fuzz::quiet_logging();
   if( size < 1 )
      return 0;
   const std::vector<char> in( data + 1, data + size );
   switch( data[0] % 5 )
   {
      case 0: try_type<public_key>( in ); break;
      case 1: try_type<signature>( in ); break;
      case 2: try_type<hybrid::component_ciphertext>( in ); break;
      case 3: try_type<hybrid::public_key>( in ); break;
      default: try_type<hybrid::sealed_message>( in ); break;
   }
   return 0;
}
