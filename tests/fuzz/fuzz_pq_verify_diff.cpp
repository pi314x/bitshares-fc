// Differential fuzzing of signature verification: the vendored implementation and OpenSSL
// must give the same answer for every (public key, message, signature). A disagreement is
// exactly the event the dual-verification rule guards against; here it aborts.
#include "fuzz_common.hpp"

#include <map>

using namespace fc::pq;
using bytes = std::vector<unsigned char>;

namespace {
   struct sample { bytes pk, sig, msg; };

   const sample& get_sample( scheme s )
   {
      static std::map<scheme, sample> cache;
      auto it = cache.find( s );
      if( it != cache.end() )
         return it->second;
      const auto key = private_key::from_seed( s, fuzz::fixed_seed( "fuzz verify" ) );
      const auto digest = fuzz::fixed_seed( "fuzz message" );
      const auto sig = key.sign( digest );
      sample smp;
      smp.pk.assign( key.get_public_key().data().begin(), key.get_public_key().data().end() );
      smp.sig.assign( sig.data().begin(), sig.data().end() );
      smp.msg.assign( reinterpret_cast<const unsigned char*>( digest.data() ),
                      reinterpret_cast<const unsigned char*>( digest.data() ) + 32 );
      return cache.emplace( s, smp ).first->second;
   }
}

extern "C" int LLVMFuzzerTestOneInput( const uint8_t* data, size_t size )
{
   fuzz::quiet_logging();
   if( size < 4 )
      return 0;
   const auto& schemes = supported_schemes();
   const scheme s = schemes[data[0] % schemes.size()];
   const int mode = data[1] % 4;
   const uint16_t offset = static_cast<uint16_t>( data[2] | ( data[3] << 8 ) );
   data += 4; size -= 4;

   sample t = get_sample( s );
   switch( mode )
   {
      case 0:   // XOR the input into the signature at an offset
         for( size_t i = 0; i < size; ++i ) t.sig[( offset + i ) % t.sig.size()] ^= data[i];
         break;
      case 1:   // XOR the input into the public key
         for( size_t i = 0; i < size; ++i ) t.pk[( offset + i ) % t.pk.size()] ^= data[i];
         break;
      case 2:   // arbitrary message
         t.msg.assign( data, data + size );
         break;
      default:  // signature of arbitrary length taken from the input
         t.sig.assign( data, data + size );
         break;
   }
   static const unsigned char empty = 0;
   const unsigned char* msg = t.msg.empty() ? &empty : t.msg.data();
   const unsigned char* sig = t.sig.empty() ? &empty : t.sig.data();
   const bool a = detail::primary_verify( s, t.pk.data(), t.pk.size(), msg, t.msg.size(), nullptr, 0, sig, t.sig.size() );
   const bool b = detail::openssl_verify( s, t.pk.data(), t.pk.size(), msg, t.msg.size(), nullptr, 0, sig, t.sig.size() );
   fuzz::require( a == b, "primary and OpenSSL verifiers disagree" );
   return 0;
}
