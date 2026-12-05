/*
 * Statistical timing-leak test for fc::pq ("dudect" method: Reparaz, Balasch, Verbauwhede,
 * "Dude, is my code constant time?", DATE 2017).
 *
 * For each operation, inputs of two classes are prepared (class 0: one fixed secret or
 * input; class 1: fresh random ones), measured in random order, and compared with Welch's
 * t-test. |t| > 10 means the running time depends on the class with overwhelming
 * confidence, i.e. a timing leak. Measurements are cropped at several percentiles, as in
 * dudect, to reduce noise; the largest |t| over the crops is reported.
 *
 * Usage: pq_timing_test [samples per class, default 2000] [dit | ablation]
 *   dit: on aarch64, set PSTATE.DIT (Data Independent Timing, Armv8.4) before measuring.
 *        Arm guarantees data-independent latency of data-processing instructions only
 *        with DIT set; this option shows whether a difference comes from that.
 *   ablation: diagnostic only, always exits 0. Separates a dependence on the secret's value
 *        from a dependence on repetition (class 0 repeats the very same data, class 1 does
 *        not): fixed-A vs fixed-B, random vs random (null test), and the same comparisons
 *        for SHAKE-256 and memcpy, which have no data-dependent code at all.
 * Exit code 1 if an operation that must be constant time shows |t| > 10.
 *
 * Positive control: the former fc::ecc ECDH (now kept only as
 * detail::ecdh_shared_secret_vartime_reference) multiplies with the variable-time
 * secp256k1_ecmult and is expected to leak; if it does not, the measurement is not sensitive
 * enough on this machine and the result is reported as inconclusive (exit code 2).
 *
 * Not covered here: ML-DSA signing, whose running time legitimately depends on the number
 * of rejection-sampling iterations (public by design in FIPS 204); the valgrind test covers
 * its secret-dependent control flow.
 *
 * Report only: SLH-DSA signing. WOTS+ signing runs each hash chain for as many steps as the
 * corresponding digit of the value being signed (the XMSS roots of the lower layers and the
 * FORS public key). These values are public, since a verifier recomputes them from the
 * signature, and the vendored library declassifies them for exactly this reason. Different
 * keys or messages therefore cost a different number of hash calls (about +-0.03 % of the
 * instructions for SLH-DSA-SHA2-128f), which a fixed-vs-random test on a quiet machine
 * detects. That is a dependence on public data, so it is printed but does not fail the
 * test; the valgrind test is the gate for secret-dependent branches and memory accesses.
 */
#include <fc/crypto/pq.hpp>

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <random>
#include <string>
#include <vector>

#if defined(__aarch64__) && defined(__linux__)
#include <sys/auxv.h>
#ifndef HWCAP_DIT
#define HWCAP_DIT (1 << 24)
#endif
/// Sets PSTATE.DIT if the CPU supports it; returns the value read back.
static bool enable_dit()
{
   if( !( getauxval( AT_HWCAP ) & HWCAP_DIT ) )
      return false;
   __asm__ volatile( ".inst 0xd503415f" ::: "memory" );   // msr dit, #1
   uint64_t v = 0;
   __asm__ volatile( "mrs %0, s3_3_c4_c2_5" : "=r"( v ) );   // mrs x, dit
   return ( v >> 24 ) & 1;
}
#else
static bool enable_dit() { return false; }
#endif

#if defined(__x86_64__) || defined(_M_X64)
#include <x86intrin.h>
static inline uint64_t ticks() { _mm_lfence(); uint64_t t = __rdtsc(); _mm_lfence(); return t; }
#else
static inline uint64_t ticks()
{
   return static_cast<uint64_t>( std::chrono::duration_cast<std::chrono::nanoseconds>(
      std::chrono::steady_clock::now().time_since_epoch() ).count() );
}
#endif

using namespace fc::pq;

namespace {
   struct welch {
      double n[2] = { 0, 0 }, mean[2] = { 0, 0 }, m2[2] = { 0, 0 };
      void add( int cls, double x )
      {
         n[cls] += 1;
         const double d = x - mean[cls];
         mean[cls] += d / n[cls];
         m2[cls] += d * ( x - mean[cls] );
      }
      double t()const
      {
         if( n[0] < 2 || n[1] < 2 ) return 0;
         const double v0 = m2[0] / ( n[0] - 1 ), v1 = m2[1] / ( n[1] - 1 );
         const double den = std::sqrt( v0 / n[0] + v1 / n[1] );
         return den > 0 ? ( mean[0] - mean[1] ) / den : 0;
      }
   };

   /// prepare(i, cls) sets up input i of class cls; run(i) is the timed operation.
   double measure( const char* name, size_t samples, const std::function<void(size_t,int)>& prepare,
                   const std::function<void(size_t)>& run )
   {
      const size_t total = 2 * samples;
      std::vector<int> cls( total );
      for( size_t i = 0; i < total; ++i ) cls[i] = i < samples ? 0 : 1;
      std::mt19937_64 rng( 12345 );
      std::shuffle( cls.begin(), cls.end(), rng );
      for( size_t i = 0; i < total; ++i ) prepare( i, cls[i] );
      for( size_t i = 0; i < std::min<size_t>( total, 50 ); ++i ) run( i );   // warm-up

      std::vector<double> t( total );
      for( size_t i = 0; i < total; ++i )
      {
         const uint64_t a = ticks();
         run( i );
         const uint64_t b = ticks();
         t[i] = static_cast<double>( b - a );
      }
      std::vector<double> sorted = t;
      std::sort( sorted.begin(), sorted.end() );
      double worst = 0;
      for( double pct : { 1.0, 0.99, 0.95, 0.90, 0.80, 0.50 } )
      {
         const double limit = sorted[ std::min( total - 1, static_cast<size_t>( pct * ( total - 1 ) ) ) ];
         welch w;
         for( size_t i = 0; i < total; ++i )
            if( t[i] <= limit ) w.add( cls[i], t[i] );
         if( std::fabs( w.t() ) > std::fabs( worst ) ) worst = w.t();
      }
      std::printf( "%-48s max |t| = %8.2f  (%zu samples per class)\n", name, std::fabs( worst ), samples );
      return std::fabs( worst );
   }

   template<typename T> void rnd( T* p, size_t n ) { RAND_bytes( reinterpret_cast<unsigned char*>( p ), static_cast<int>( n ) ); }
   /// Diagnostic for a fixed-vs-random difference: is it the value of the secret, or the fact
   /// that class 0 repeats identical data? Each comparison is run in three forms:
   /// fixed vs random, fixed A vs fixed B (two different repeated values) and random vs
   /// random (null test, both classes drawn the same way).
   int ablation( size_t samples )
   {
      enum mode { fixed_random, fixed_fixed, random_random };
      const char* names[] = { "fixed vs random", "fixed A vs fixed B", "random vs random (null)" };
      // fill(dst, cls, m, a, b): class data for mode m from fixed values a (class 0) and b.
      auto fill = []( unsigned char* dst, size_t n, int c, int m, const unsigned char* a, const unsigned char* b ) {
         if( m == fixed_random ) { if( c ) rnd( dst, n ); else std::memcpy( dst, a, n ); }
         else if( m == fixed_fixed ) std::memcpy( dst, c ? b : a, n );
         else rnd( dst, n );
      };
      char label[96];

      // ML-KEM-1024 implicit rejection, varying z only (as in the main test).
      {
         std::vector<kem::private_key> keys( 2 * samples );
         std::array<unsigned char, kem::keygen_seed_size> base;
         rnd( base.data(), base.size() );
         unsigned char za[32], zb[32];
         rnd( za, 32 ); rnd( zb, 32 );
         std::vector<char> ct( kem::ciphertext_size );
         rnd( ct.data(), ct.size() );
         for( int m = 0; m < 3; ++m )
         {
            std::snprintf( label, sizeof( label ), "ML-KEM z: %s", names[m] );
            measure( label, samples,
               [&]( size_t i, int c ) {
                  auto s2 = base;
                  fill( s2.data() + 32, 32, c, m, za, zb );
                  keys[i] = kem::private_key::from_seed( s2 ); },
               [&]( size_t i ) { volatile auto ss = keys[i].decapsulate( ct ); (void)ss; } );
         }
      }

      // SHAKE-256 over 64 bytes (the J(z||c) step has this shape): pure bitwise code.
      {
         std::vector<std::array<unsigned char, 64>> in( 2 * samples );
         unsigned char a[64], b[64];
         rnd( a, 64 ); rnd( b, 64 );
         EVP_MD_CTX* ctx = EVP_MD_CTX_new();
         for( int m = 0; m < 3; ++m )
         {
            std::snprintf( label, sizeof( label ), "SHAKE-256: %s", names[m] );
            measure( label, samples,
               [&]( size_t i, int c ) { fill( in[i].data(), 64, c, m, a, b ); },
               [&]( size_t i ) {
                  unsigned char out[32];
                  EVP_DigestInit_ex( ctx, EVP_shake256(), nullptr );
                  EVP_DigestUpdate( ctx, in[i].data(), 64 );
                  EVP_DigestFinalXOF( ctx, out, sizeof( out ) );
                  volatile unsigned char sink = out[0]; (void)sink; } );
         }
         EVP_MD_CTX_free( ctx );
      }

      // memcpy of a decapsulation-key-sized buffer: no computation at all.
      {
         const size_t n = 3168;
         std::vector<std::vector<unsigned char>> in( 2 * samples, std::vector<unsigned char>( n ) );
         std::vector<unsigned char> a( n ), b( n ), out( n );
         rnd( a.data(), n ); rnd( b.data(), n );
         for( int m = 0; m < 3; ++m )
         {
            std::snprintf( label, sizeof( label ), "memcpy 3168 B: %s", names[m] );
            measure( label, samples,
               [&]( size_t i, int c ) { fill( in[i].data(), n, c, m, a.data(), b.data() ); },
               [&]( size_t i ) {
                  std::memcpy( out.data(), in[i].data(), n );
                  __asm__ volatile( "" ::"r"( out.data() ) : "memory" ); } );
         }
      }

      // SLH-DSA-SHA2-128f signing, fixed A vs fixed B and null.
      {
         const size_t n = samples / 4 + 10;
         std::vector<std::vector<unsigned char>> sks( 2 * n );
         unsigned char a[48], b[48];
         rnd( a, 48 ); rnd( b, 48 );
         const std::vector<unsigned char> msg( 32, 0x42 );
         for( int m = 0; m < 3; ++m )
         {
            std::snprintf( label, sizeof( label ), "SLH-DSA sign: %s", names[m] );
            measure( label, n,
               [&]( size_t i, int c ) {
                  unsigned char k[48];
                  fill( k, 48, c, m, a, b );
                  std::vector<unsigned char> pk, x( k, k + 16 ), y( k + 16, k + 32 ), z( k + 32, k + 48 );
                  detail::slhdsa_keygen_internal( scheme::slh_dsa_sha2_128f, x, y, z, pk, sks[i] ); },
               [&]( size_t i ) { auto sig = detail::primary_sign( scheme::slh_dsa_sha2_128f, sks[i], msg, {}, nullptr ); (void)sig; } );
         }
      }
      // SLH-DSA-SHA2-128f signing with ONE key and different messages. The FORS and hypertree
      // indices are derived from the message digest and are public (they follow from the
      // signature); FIPS 205 lets memory accesses depend on them. If varying only the message
      // shows the same kind of difference as varying the key, the key-to-key difference is
      // explained by these public indices.
      {
         const size_t n = samples / 4 + 10;
         std::vector<unsigned char> pk, sk, x( 16 ), y( 16 ), z( 16 );
         rnd( x.data(), 16 ); rnd( y.data(), 16 ); rnd( z.data(), 16 );
         detail::slhdsa_keygen_internal( scheme::slh_dsa_sha2_128f, x, y, z, pk, sk );
         std::vector<std::vector<unsigned char>> msgs( 2 * n, std::vector<unsigned char>( 32 ) );
         unsigned char a[32], b[32];
         rnd( a, 32 ); rnd( b, 32 );
         for( int m = 0; m < 3; ++m )
         {
            std::snprintf( label, sizeof( label ), "SLH-DSA one key, message: %s", names[m] );
            measure( label, n,
               [&]( size_t i, int c ) { fill( msgs[i].data(), 32, c, m, a, b ); },
               [&]( size_t i ) { auto sig = detail::primary_sign( scheme::slh_dsa_sha2_128f, sk, msgs[i], {}, nullptr ); (void)sig; } );
         }
      }

      // SLH-DSA-SHA2-128f: vary one key component only (fixed A vs fixed B), to tell a
      // dependence on the secret parts (SK.seed, SK.prf) from one on the public PK.seed.
      {
         const size_t n = samples / 4 + 10;
         std::vector<std::vector<unsigned char>> sks( 2 * n );
         std::vector<unsigned char> base_x( 16 ), base_y( 16 ), base_z( 16 ), va( 16 ), vb( 16 );
         rnd( base_x.data(), 16 ); rnd( base_y.data(), 16 ); rnd( base_z.data(), 16 );
         rnd( va.data(), 16 ); rnd( vb.data(), 16 );
         const std::vector<unsigned char> msg( 32, 0x42 );
         const char* part_names[] = { "SK.seed", "SK.prf", "PK.seed" };
         // slhdsa_keygen_internal( scheme, sk_seed, sk_prf, pk_seed, pk, sk )
         for( int part = 0; part < 3; ++part )
         {
            std::snprintf( label, sizeof( label ), "SLH-DSA only %s: fixed A vs fixed B", part_names[part] );
            measure( label, n,
               [&]( size_t i, int c ) {
                  std::vector<unsigned char> pk, x = base_x, y = base_y, z = base_z;
                  std::vector<unsigned char>& v = part == 0 ? x : part == 1 ? y : z;
                  v = c ? vb : va;
                  detail::slhdsa_keygen_internal( scheme::slh_dsa_sha2_128f, x, y, z, pk, sks[i] ); },
               [&]( size_t i ) { auto sig = detail::primary_sign( scheme::slh_dsa_sha2_128f, sks[i], msg, {}, nullptr ); (void)sig; } );
         }
      }

      // secp256k1 ECDH through OpenSSL (hybrid KEM component).
      {
         const auto peer = fc::ecc::private_key::generate().get_public_key();
         std::vector<fc::ecc::private_key> scalars( 2 * samples );
         const auto sa = fc::ecc::private_key::generate().get_secret();
         const auto sb = fc::ecc::private_key::generate().get_secret();
         for( int m = 0; m < 3; ++m )
         {
            std::snprintf( label, sizeof( label ), "ECDH: %s", names[m] );
            measure( label, samples,
               [&]( size_t i, int c ) {
                  fc::sha256 k;
                  if( m == random_random || ( m == fixed_random && c ) )
                     k = fc::ecc::private_key::generate().get_secret();
                  else
                     k = c ? sb : sa;
                  scalars[i] = fc::ecc::private_key::regenerate( k ); },
               [&]( size_t i ) { volatile auto ss = ecdh_shared_secret( scalars[i], peer ); (void)ss; } );
         }
      }
      std::printf( "RESULT: ablation finished (diagnostic, no verdict)\n" );
      return 0;
   }
}

int main( int argc, char** argv )
{
   const size_t samples = argc > 1 ? std::strtoul( argv[1], nullptr, 10 ) : 2000;
   if( argc > 2 && std::string( argv[2] ) == "dit" )
   {
      const bool on = enable_dit();
      std::printf( "PSTATE.DIT: %s\n", on ? "enabled" : "not available on this CPU / platform" );
      if( !on )
         return 3;
   }
   if( argc > 2 && std::string( argv[2] ) == "ablation" )
      return ablation( samples );
   const double threshold = 10.0;
   bool leak = false;

   // ML-KEM-1024 decapsulation: valid ciphertext (class 0) vs random ciphertexts that hit
   // implicit rejection (class 1). FIPS 203 requires both paths to take the same time.
   {
      std::array<unsigned char, kem::keygen_seed_size> seed;
      rnd( seed.data(), seed.size() );
      const auto key = kem::private_key::from_seed( seed );
      const auto valid = kem::encapsulate( key.get_public_key() ).ciphertext;
      std::vector<std::vector<char>> in( 2 * samples );
      leak |= measure( "ML-KEM-1024 decaps: valid vs invalid ciphertext", samples,
         [&]( size_t i, int c ) { in[i] = valid; if( c ) rnd( in[i].data(), in[i].size() ); },
         [&]( size_t i ) { volatile auto ss = key.decapsulate( in[i] ); (void)ss; } ) > threshold;
   }

   // ML-KEM-1024 decapsulation: fixed vs random implicit-rejection secret z, with d (and so
   // the public rho and the secret vector s) unchanged and an invalid ciphertext, so that z is
   // used. Varying d as well would also vary the public rho, whose matrix expansion uses
   // rejection sampling and legitimately takes data-dependent time (FIPS 203 SampleNTT);
   // the secret vector s is covered by the valgrind test.
   {
      std::vector<kem::private_key> keys( 2 * samples );
      std::array<unsigned char, kem::keygen_seed_size> fixed;
      rnd( fixed.data(), fixed.size() );
      std::vector<char> ct( kem::ciphertext_size );
      rnd( ct.data(), ct.size() );
      // Both classes build their keys the same way (from_seed), so that heap layout and
      // alignment cannot differ systematically between the classes.
      leak |= measure( "ML-KEM-1024 decaps: fixed vs random z (rejection)", samples,
         [&]( size_t i, int c ) {
            auto s2 = fixed;
            if( c ) rnd( s2.data() + 32, 32 );
            keys[i] = kem::private_key::from_seed( s2 ); },
         [&]( size_t i ) { volatile auto ss = keys[i].decapsulate( ct ); (void)ss; } ) > threshold;
   }

   // SLH-DSA-SHA2-128f signing: fixed vs random secret key, same message, deterministic.
   {
      const size_t n = samples / 4 + 10;   // signing is slow; fewer samples
      std::vector<std::vector<unsigned char>> sks( 2 * n );
      std::vector<unsigned char> a( 16 ), b( 16 ), d( 16 );
      rnd( a.data(), 16 ); rnd( b.data(), 16 ); rnd( d.data(), 16 );
      const std::vector<unsigned char> msg( 32, 0x42 );
      measure( "SLH-DSA-SHA2-128f sign (report only, see top)", n,
         [&]( size_t i, int c ) {
            // Same construction path for both classes (see the ML-KEM case).
            std::vector<unsigned char> pk, x = a, y = b, z = d;
            if( c ) { rnd( x.data(), 16 ); rnd( y.data(), 16 ); rnd( z.data(), 16 ); }
            detail::slhdsa_keygen_internal( scheme::slh_dsa_sha2_128f, x, y, z, pk, sks[i] ); },
         [&]( size_t i ) { auto sig = detail::primary_sign( scheme::slh_dsa_sha2_128f, sks[i], msg, {}, nullptr ); (void)sig; } );
   }

   // secp256k1 ECDH (hybrid KEM component): fixed vs random secret scalar, same peer key.
   const auto peer = fc::ecc::private_key::generate().get_public_key();
   std::vector<fc::ecc::private_key> scalars( 2 * samples );
   const auto fixed_scalar = fc::ecc::private_key::regenerate( fc::sha256::hash( std::string( "low weight" ) ) );
   const auto fixed_secret = fixed_scalar.get_secret();
   auto prep = [&]( size_t i, int c ) {
      scalars[i] = fc::ecc::private_key::regenerate( c ? fc::ecc::private_key::generate().get_secret() : fixed_secret ); };
   leak |= measure( "ECDH (OpenSSL ladder, used by hybrid KEM)", samples, prep,
      [&]( size_t i ) { volatile auto ss = ecdh_shared_secret( scalars[i], peer ); (void)ss; } ) > threshold;

   // fc::ecc::private_key::get_shared_secret (legacy memos, P2P sockets) must be constant
   // time as well; it now uses the same ladder.
   leak |= measure( "fc::ecc get_shared_secret (memos, P2P)", samples, prep,
      [&]( size_t i ) { volatile auto ss = scalars[i].get_shared_secret( peer ); (void)ss; } ) > threshold;

   // Positive control: the former variable-time ECDH. Expected to leak.
   const double control = measure( "control: former fc::ecc ECDH (variable time)", samples, prep,
      [&]( size_t i ) { volatile auto ss = detail::ecdh_shared_secret_vartime_reference( scalars[i], peer ); (void)ss; } );

   if( leak )
   {
      std::printf( "RESULT: timing leak detected (|t| > %.0f)\n", threshold );
      return 1;
   }
   if( control <= threshold )
   {
      std::printf( "RESULT: inconclusive - the positive control did not leak, measurements too noisy\n" );
      return 2;
   }
   std::printf( "RESULT: no leak detected; positive control detected (|t| = %.1f)\n", control );
   return 0;
}
