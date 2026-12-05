// Differential fuzzing of ML-KEM-1024 decapsulation: for any ciphertext, including invalid
// ones (implicit rejection), fc and OpenSSL must derive the same shared secret.
#include "fuzz_common.hpp"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

using namespace fc::pq;

namespace {
   struct fixture {
      kem::private_key fc_key;
      EVP_PKEY* ossl = nullptr;
      std::vector<char> valid_ct;

      fixture()
      {
         std::array<unsigned char, kem::keygen_seed_size> seed;
         for( size_t i = 0; i < seed.size(); ++i ) seed[i] = static_cast<unsigned char>( 3 * i + 1 );
         fc_key = kem::private_key::from_seed( seed );
         EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name( nullptr, "ML-KEM-1024", nullptr );
         OSSL_PARAM params[] = {
            OSSL_PARAM_construct_octet_string( OSSL_PKEY_PARAM_ML_KEM_SEED, seed.data(), seed.size() ),
            OSSL_PARAM_construct_end()
         };
         fuzz::require( ctx && EVP_PKEY_fromdata_init( ctx ) == 1 &&
                        EVP_PKEY_fromdata( ctx, &ossl, EVP_PKEY_KEYPAIR, params ) == 1, "OpenSSL key setup" );
         EVP_PKEY_CTX_free( ctx );
         valid_ct = kem::encapsulate( fc_key.get_public_key() ).ciphertext;
      }
   };
}

extern "C" int LLVMFuzzerTestOneInput( const uint8_t* data, size_t size )
{
   fuzz::quiet_logging();
   static fixture f;
   if( size < 1 )
      return 0;
   std::vector<char> ct = f.valid_ct;
   if( data[0] & 1 )   // XOR mutation of a valid ciphertext
      for( size_t i = 1; i < size; ++i ) ct[( i - 1 ) % ct.size()] ^= static_cast<char>( data[i] );
   else                // ciphertext taken from the input, zero-padded
      for( size_t i = 0; i < ct.size(); ++i ) ct[i] = i + 1 < size ? static_cast<char>( data[i + 1] ) : 0;

   const fc::sha256 a = f.fc_key.decapsulate( ct );

   EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey( nullptr, f.ossl, nullptr );
   unsigned char ss[32];
   size_t ss_len = sizeof( ss );
   fuzz::require( ctx && EVP_PKEY_decapsulate_init( ctx, nullptr ) == 1 &&
                  EVP_PKEY_decapsulate( ctx, ss, &ss_len, reinterpret_cast<const unsigned char*>( ct.data() ),
                                        ct.size() ) == 1 && ss_len == 32, "OpenSSL decapsulation" );
   EVP_PKEY_CTX_free( ctx );
   fuzz::require( std::equal( ss, ss + 32, reinterpret_cast<const unsigned char*>( a.data() ) ),
                  "fc and OpenSSL ML-KEM shared secrets differ" );
   return 0;
}
