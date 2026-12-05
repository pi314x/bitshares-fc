// Hybrid KEM message parsing and opening with a fixed recipient key: arbitrary input must
// either be rejected with an fc::exception or decrypt; it must never crash. Mutations of a
// valid message must never decrypt to anything (AES-GCM authentication).
#include "fuzz_common.hpp"

using namespace fc::pq;

extern "C" int LLVMFuzzerTestOneInput( const uint8_t* data, size_t size )
{
   fuzz::quiet_logging();
   static const hybrid::private_key key = []() {
      std::array<unsigned char, kem::keygen_seed_size> seed{};
      seed[0] = 1;
      return hybrid::private_key::from_parts( fc::ecc::private_key::regenerate( fuzz::fixed_seed( "fuzz hybrid" ) ),
                                              kem::private_key::from_seed( seed ) );
   }();
   static const std::vector<char> aad = { 'a', 'a', 'd' };
   static const std::vector<char> valid = fc::raw::pack( hybrid::seal( key.get_public_key(), { 'h', 'i' }, aad ) );
   if( size < 1 )
      return 0;
   std::vector<char> in;
   bool mutated = false;
   if( data[0] & 1 )
   {
      in = valid;
      for( size_t i = 1; i < size; ++i )
      {
         in[( i - 1 ) % in.size()] ^= static_cast<char>( data[i] );
         mutated = mutated || data[i] != 0;
      }
   }
   else
      in.assign( data + 1, data + size );
   try
   {
      const auto msg = fc::raw::unpack<hybrid::sealed_message>( in );
      const auto plain = hybrid::open( key, msg, aad );
      fuzz::require( !mutated || fc::raw::pack( msg ) == valid, "modified hybrid message was accepted" );
      (void)plain;
   }
   catch( const fc::exception& ) {}
   return 0;
}
