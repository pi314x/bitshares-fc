/*
 * Constant-time test for fc::pq secret-key operations, run under valgrind memcheck.
 *
 * Build with -DFC_PQ_CT_TESTING=ON and run:
 *   valgrind --error-exitcode=1 --track-origins=yes tests/pq_ct/pq_ct_test
 *
 * Every secret input (seeds, expanded secret keys, signing randomness) is marked as
 * undefined memory. Valgrind then reports every conditional branch and every memory
 * address that depends on a secret. The vendored libraries declassify only values that
 * are public by design (e.g. the rejection decision in ML-DSA signing, or the signature
 * itself). Outputs are declassified here before they are checked.
 *
 * Limitation: valgrind does not see variable-latency instructions (e.g. division on some
 * CPUs) unless a patched valgrind is used, and it does not cover OpenSSL's own assembly.
 */
#include <fc/crypto/pq.hpp>

#include <valgrind/memcheck.h>

#include <cstdio>
#include <cstring>
#include <vector>

using namespace fc::pq;
using bytes = std::vector<unsigned char>;

namespace {
   template<typename T> void secret( T* p, size_t n ) { VALGRIND_MAKE_MEM_UNDEFINED( p, n ); }
   template<typename T> void declassify( T* p, size_t n ) { VALGRIND_MAKE_MEM_DEFINED( p, n ); }

   bytes fill( size_t n, unsigned char v )
   {
      bytes b( n );
      for( size_t i = 0; i < n; ++i ) b[i] = static_cast<unsigned char>( v + i );
      return b;
   }

   int failures = 0;
   void check( bool ok, const char* what )
   {
      std::printf( "%s %s\n", ok ? "ok  " : "FAIL", what );
      if( !ok ) ++failures;
   }
}

int main( int argc, char** argv )
{
   const bytes msg = fill( 32, 0x11 );

   // Negative control: "--self-check" branches on a secret on purpose. Valgrind must report
   // it; CI runs this mode and expects a failure, which proves the harness is effective.
   if( argc > 1 && std::strcmp( argv[1], "--self-check" ) == 0 )
   {
      bytes key = fill( 32, 0x01 );
      secret( key.data(), key.size() );
      volatile int sink = 0;
      if( key[0] == 0x01 )   // secret-dependent branch
         sink = 1;
      std::printf( "self-check done (%d)\n", sink );
      return 0;
   }

   // ML-DSA: key generation and signing (hedged and deterministic) with secret inputs.
   for( auto s : { scheme::ml_dsa_65, scheme::ml_dsa_87 } )
   {
      bytes xi = fill( 32, 0x20 ), pk, sk, rnd = fill( 32, 0x40 );
      secret( xi.data(), xi.size() );
      detail::mldsa_keygen_internal( s, xi.data(), pk, sk );
      declassify( pk.data(), pk.size() );
      secret( sk.data(), sk.size() );
      secret( rnd.data(), rnd.size() );
      auto sig = detail::primary_sign( s, sk, msg, {}, rnd.data() );
      declassify( sig.data(), sig.size() );
      auto sig2 = detail::primary_sign( s, sk, msg, {}, nullptr );
      declassify( sig2.data(), sig2.size() );
      check( detail::primary_verify( s, pk.data(), pk.size(), msg.data(), msg.size(), nullptr, 0,
                                     sig.data(), sig.size() ), get_scheme_info( s ).name );
   }

   // SLH-DSA: key generation and signing. 128f only: the "s" sets take minutes under valgrind
   // and run the same code with other parameters.
   {
      const scheme s = scheme::slh_dsa_sha2_128f;
      const size_t n = 16;
      bytes sk_seed = fill( n, 0x01 ), sk_prf = fill( n, 0x31 ), pk_seed = fill( n, 0x61 ), pk, sk;
      bytes rnd = fill( n, 0x71 );
      secret( sk_seed.data(), n );
      secret( sk_prf.data(), n );
      detail::slhdsa_keygen_internal( s, sk_seed, sk_prf, pk_seed, pk, sk );
      declassify( pk.data(), pk.size() );
      secret( sk.data(), 2 * n );                 // SK.seed || SK.prf; PK.seed || PK.root are public
      secret( rnd.data(), n );
      auto sig = detail::primary_sign( s, sk, msg, {}, rnd.data() );
      declassify( sig.data(), sig.size() );
      declassify( sk.data(), sk.size() );
      check( detail::primary_verify( s, pk.data(), pk.size(), msg.data(), msg.size(), nullptr, 0,
                                     sig.data(), sig.size() ), get_scheme_info( s ).name );
   }

   // ML-KEM-1024: key generation, encapsulation and decapsulation (incl. implicit rejection).
   {
      bytes seed = fill( 64, 0x50 ), pk, sk, m = fill( 32, 0x90 ), ct, ss, ss2, ss3;
      secret( seed.data(), seed.size() );
      detail::mlkem_keygen_derand( seed.data(), pk, sk );
      declassify( pk.data(), pk.size() );
      secret( sk.data(), sk.size() );
      secret( m.data(), m.size() );
      detail::mlkem_encaps_derand( pk, m.data(), ct, ss );
      declassify( ct.data(), ct.size() );
      detail::mlkem_decaps( sk, ct, ss2 );
      ct[5] ^= 1;
      detail::mlkem_decaps( sk, ct, ss3 );       // implicit rejection must also be constant time
      declassify( ss.data(), ss.size() );
      declassify( ss2.data(), ss2.size() );
      declassify( ss3.data(), ss3.size() );
      check( ss == ss2 && ss != ss3, "ML-KEM-1024" );
   }

   std::printf( "%s\n", failures ? "FAILED" : "constant-time test finished (see valgrind report)" );
   return failures ? 1 : 0;
}
