/*
 * Post-quantum cryptography for BitShares: implementation of fc/crypto/pq.hpp.
 *
 * Primary implementations (vendored, pinned, portable C):
 *   ML-DSA  - vendor/mldsa-native
 *   ML-KEM  - vendor/mlkem-native
 *   SLH-DSA - vendor/slhdsa-c
 * Second, independent verifier: OpenSSL >= 3.5 (pinned, statically linked).
 *
 * Draft for human review; see POST_QUANTUM.md.
 */
#include <fc/crypto/pq.hpp>
#include <fc/crypto/hex.hpp>
#include <fc/log/logger.hpp>
#include <fc/variant.hpp>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/bn.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <set>
#include <limits>
#include <memory>

#include <secp256k1.h>
#include "_elliptic_impl_priv.hpp"   // fc::ecc::detail::_get_context() (secp256k1)

#include "pq_vendor_config.h"

#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H
#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#include "mlkem_native.h"
#include "slh_dsa.h"

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "fc::pq requires OpenSSL >= 3.5"
#endif

#if defined(FC_PQ_FAULT_INJECTION) && defined(FC_PQ_CONSENSUS_BUILD)
#error "FC_PQ_FAULT_INJECTION must never be enabled in a consensus build"
#endif

namespace fc { namespace pq {

namespace {

   const std::array<scheme_info, 6> g_schemes = {{
      { scheme::ml_dsa_65,          "ML-DSA-65",          family::lattice,
        MLDSA65_PUBLICKEYBYTES, MLDSA65_SECRETKEYBYTES, MLDSA65_BYTES },
      { scheme::ml_dsa_87,          "ML-DSA-87",          family::lattice,
        MLDSA87_PUBLICKEYBYTES, MLDSA87_SECRETKEYBYTES, MLDSA87_BYTES },
      { scheme::slh_dsa_sha2_128s,  "SLH-DSA-SHA2-128s",  family::hash_based, 32,  64,  7856 },
      { scheme::slh_dsa_sha2_128f,  "SLH-DSA-SHA2-128f",  family::hash_based, 32,  64, 17088 },
      { scheme::slh_dsa_sha2_192s,  "SLH-DSA-SHA2-192s",  family::hash_based, 48,  96, 16224 },
      { scheme::slh_dsa_shake_256s, "SLH-DSA-SHAKE-256s", family::hash_based, 64, 128, 29792 }
   }};

   static_assert( kem::public_key_size  == MLKEM1024_PUBLICKEYBYTES,  "ML-KEM size mismatch" );
   static_assert( kem::secret_key_size  == MLKEM1024_SECRETKEYBYTES,  "ML-KEM size mismatch" );
   static_assert( kem::ciphertext_size  == MLKEM1024_CIPHERTEXTBYTES, "ML-KEM size mismatch" );
   static_assert( kem::shared_secret_size == MLKEM_BYTES,             "ML-KEM size mismatch" );

   bool is_mldsa( scheme s ) { return s == scheme::ml_dsa_65 || s == scheme::ml_dsa_87; }

   const slh_param_t* slh_params( scheme s )
   {
      switch( s )
      {
         case scheme::slh_dsa_sha2_128s:  return &slh_dsa_sha2_128s;
         case scheme::slh_dsa_sha2_128f:  return &slh_dsa_sha2_128f;
         case scheme::slh_dsa_sha2_192s:  return &slh_dsa_sha2_192s;
         case scheme::slh_dsa_shake_256s: return &slh_dsa_shake_256s;
         default: FC_THROW_EXCEPTION( fc::assert_exception, "Not an SLH-DSA scheme" );
      }
   }

   /// SLH-DSA security parameter n (bytes): public key = 2n, secret key = 4n.
   size_t slh_n( scheme s ) { return get_scheme_info( s ).public_key_size / 2; }

   void random_bytes( unsigned char* out, size_t len )
   {
      FC_ASSERT( len <= static_cast<size_t>( std::numeric_limits<int>::max() ) );
      FC_ASSERT( RAND_bytes( out, static_cast<int>( len ) ) == 1, "OpenSSL RAND_bytes failed" );
   }

   std::vector<unsigned char> openssl_digest( const char* algorithm, const unsigned char* data,
                                              size_t size, size_t xof_out_len = 0 )
   {
      std::unique_ptr<EVP_MD, decltype(&EVP_MD_free)> md( EVP_MD_fetch( nullptr, algorithm, nullptr ),
                                                           &EVP_MD_free );
      FC_ASSERT( md, "OpenSSL digest ${a} unavailable", ("a",algorithm) );
      std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx( EVP_MD_CTX_new(), &EVP_MD_CTX_free );
      FC_ASSERT( ctx && EVP_DigestInit_ex2( ctx.get(), md.get(), nullptr ) == 1 );
      FC_ASSERT( EVP_DigestUpdate( ctx.get(), data, size ) == 1 );
      std::vector<unsigned char> out;
      if( xof_out_len > 0 )
      {
         out.resize( xof_out_len );
         FC_ASSERT( EVP_DigestFinalXOF( ctx.get(), out.data(), out.size() ) == 1 );
      }
      else
      {
         out.resize( EVP_MAX_MD_SIZE );
         unsigned int len = 0;
         FC_ASSERT( EVP_DigestFinal_ex( ctx.get(), out.data(), &len ) == 1 );
         out.resize( len );
      }
      return out;
   }

   /// HKDF-SHA-512 (RFC 5869, SP 800-56C) with an empty salt.
   std::vector<unsigned char> hkdf_sha512( const unsigned char* ikm, size_t ikm_size,
                                           const std::string& info, size_t out_len )
   {
      std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)> kdf( EVP_KDF_fetch( nullptr, "HKDF", nullptr ),
                                                             &EVP_KDF_free );
      FC_ASSERT( kdf, "OpenSSL HKDF unavailable" );
      std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> ctx( EVP_KDF_CTX_new( kdf.get() ),
                                                                     &EVP_KDF_CTX_free );
      FC_ASSERT( ctx );
      char digest_name[] = "SHA512";
      OSSL_PARAM params[] = {
         OSSL_PARAM_construct_utf8_string( OSSL_KDF_PARAM_DIGEST, digest_name, 0 ),
         OSSL_PARAM_construct_octet_string( OSSL_KDF_PARAM_KEY, const_cast<unsigned char*>( ikm ), ikm_size ),
         OSSL_PARAM_construct_octet_string( OSSL_KDF_PARAM_INFO, const_cast<char*>( info.data() ), info.size() ),
         OSSL_PARAM_construct_end()
      };
      std::vector<unsigned char> out( out_len );
      FC_ASSERT( EVP_KDF_derive( ctx.get(), out.data(), out.size(), params ) == 1, "HKDF failed" );
      return out;
   }

   const unsigned char* uchar( const std::vector<char>& v )
   { return reinterpret_cast<const unsigned char*>( v.data() ); }

   std::atomic<uint64_t> g_disagreements{ 0 };

#ifdef FC_PQ_FAULT_INJECTION
   std::atomic<int> g_fault{ 0 };
#endif

} // anonymous namespace

const scheme_info& get_scheme_info( scheme s )
{
   for( const auto& info : g_schemes )
      if( info.id == s )
         return info;
   FC_THROW_EXCEPTION( fc::assert_exception, "Unsupported post-quantum scheme ${s}",
                       ("s", static_cast<uint32_t>( s )) );
}

bool is_supported( uint8_t scheme_id )
{
   return std::any_of( g_schemes.begin(), g_schemes.end(),
                       [scheme_id]( const scheme_info& i ){ return static_cast<uint8_t>( i.id ) == scheme_id; } );
}

const std::vector<scheme>& supported_schemes()
{
   static const std::vector<scheme> all = [](){
      std::vector<scheme> v;
      for( const auto& info : g_schemes ) v.push_back( info.id );
      return v;
   }();
   return all;
}

fc::sha256 sha3_256( const char* data, size_t size )
{
   const auto d = openssl_digest( "SHA3-256", reinterpret_cast<const unsigned char*>( data ), size );
   FC_ASSERT( d.size() == 32 );
   fc::sha256 result;
   std::copy( d.begin(), d.end(), reinterpret_cast<unsigned char*>( result.data() ) );
   return result;
}

struct sha3_256_encoder::impl
{
   std::unique_ptr<EVP_MD, decltype(&EVP_MD_free)> md{ EVP_MD_fetch( nullptr, "SHA3-256", nullptr ), &EVP_MD_free };
   std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{ EVP_MD_CTX_new(), &EVP_MD_CTX_free };
   bool finished = false;
};

sha3_256_encoder::sha3_256_encoder() : my( new impl )
{
   FC_ASSERT( my->md, "OpenSSL digest SHA3-256 unavailable" );
   FC_ASSERT( my->ctx && EVP_DigestInit_ex2( my->ctx.get(), my->md.get(), nullptr ) == 1 );
}

sha3_256_encoder::~sha3_256_encoder() = default;

void sha3_256_encoder::write( const char* data, size_t size )
{
   FC_ASSERT( !my->finished, "SHA3-256 encoder already finished" );
   FC_ASSERT( EVP_DigestUpdate( my->ctx.get(), data, size ) == 1 );
}

fc::sha256 sha3_256_encoder::result()
{
   FC_ASSERT( !my->finished, "SHA3-256 encoder already finished" );
   my->finished = true;
   unsigned char out[EVP_MAX_MD_SIZE];
   unsigned int len = 0;
   FC_ASSERT( EVP_DigestFinal_ex( my->ctx.get(), out, &len ) == 1 && len == 32 );
   fc::sha256 result;
   std::copy( out, out + 32, reinterpret_cast<unsigned char*>( result.data() ) );
   return result;
}

std::vector<unsigned char> hkdf_sha512( const std::vector<unsigned char>& ikm, const std::string& info, size_t out_len )
{
   FC_ASSERT( out_len > 0 && out_len <= 255 * 64, "Invalid HKDF output length" );
   return hkdf_sha512( ikm.data(), ikm.size(), info, out_len );
}

// ---------------------------------------------------------------------------------------
// detail: primary implementations
// ---------------------------------------------------------------------------------------
namespace detail {

void mldsa_keygen_internal( scheme s, const unsigned char xi[32],
                            std::vector<unsigned char>& pk, std::vector<unsigned char>& sk )
{
   const auto& info = get_scheme_info( s );
   FC_ASSERT( is_mldsa( s ) );
   pk.resize( info.public_key_size );
   sk.resize( info.private_key_size );
   const int rc = ( s == scheme::ml_dsa_65 ) ? fc_pq_mldsa65_keypair_internal( pk.data(), sk.data(), xi )
                                             : fc_pq_mldsa87_keypair_internal( pk.data(), sk.data(), xi );
   FC_ASSERT( rc == 0, "ML-DSA key generation failed (${rc})", ("rc",rc) );
}

void slhdsa_keygen_internal( scheme s, const std::vector<unsigned char>& sk_seed,
                             const std::vector<unsigned char>& sk_prf,
                             const std::vector<unsigned char>& pk_seed,
                             std::vector<unsigned char>& pk, std::vector<unsigned char>& sk )
{
   const auto& info = get_scheme_info( s );
   const size_t n = slh_n( s );
   FC_ASSERT( sk_seed.size() == n && sk_prf.size() == n && pk_seed.size() == n );
   pk.resize( info.public_key_size );
   sk.resize( info.private_key_size );
   const int rc = slh_keygen_internal( sk.data(), pk.data(), sk_seed.data(), sk_prf.data(),
                                       pk_seed.data(), slh_params( s ) );
   FC_ASSERT( rc == 0, "SLH-DSA key generation failed" );
}

std::vector<unsigned char> primary_sign( scheme s, const std::vector<unsigned char>& sk,
                                         const std::vector<unsigned char>& msg,
                                         const std::vector<unsigned char>& ctx,
                                         const unsigned char* rnd )
{
   const auto& info = get_scheme_info( s );
   FC_ASSERT( sk.size() == info.private_key_size, "Invalid secret key size" );
   FC_ASSERT( ctx.size() <= 255, "Context string too long" );
   std::vector<unsigned char> sig( info.signature_size );
   if( is_mldsa( s ) )
   {
      // Pure ML-DSA: M' = 0x00 || len(ctx) || ctx || M (FIPS 204, Algorithm 2)
      std::vector<unsigned char> pre;
      pre.push_back( 0 );
      pre.push_back( static_cast<unsigned char>( ctx.size() ) );
      pre.insert( pre.end(), ctx.begin(), ctx.end() );
      std::array<unsigned char, MLDSA_RNDBYTES> rnd_buf{};   // all zero = deterministic variant
      if( rnd != nullptr )
         std::copy( rnd, rnd + MLDSA_RNDBYTES, rnd_buf.begin() );
      const int rc = ( s == scheme::ml_dsa_65 )
         ? fc_pq_mldsa65_signature_internal( sig.data(), msg.data(), msg.size(), pre.data(), pre.size(),
                                             rnd_buf.data(), sk.data(), 0 )
         : fc_pq_mldsa87_signature_internal( sig.data(), msg.data(), msg.size(), pre.data(), pre.size(),
                                             rnd_buf.data(), sk.data(), 0 );
      OPENSSL_cleanse( rnd_buf.data(), rnd_buf.size() );
      FC_ASSERT( rc == 0, "ML-DSA signing failed (${rc})", ("rc",rc) );
   }
   else
   {
      // Pure SLH-DSA (FIPS 205, Algorithm 22). addrnd == nullptr: deterministic variant.
      const size_t len = slh_sign( sig.data(), msg.data(), msg.size(), ctx.data(), ctx.size(),
                                   sk.data(), rnd, slh_params( s ) );
      FC_ASSERT( len == info.signature_size, "SLH-DSA signing failed" );
   }
   return sig;
}

bool primary_verify( scheme s, const unsigned char* pk, size_t pk_size,
                     const unsigned char* msg, size_t msg_size,
                     const unsigned char* ctx, size_t ctx_size,
                     const unsigned char* sig, size_t sig_size )
{
   if( !is_supported( static_cast<uint8_t>( s ) ) )
      return false;
   const auto& info = get_scheme_info( s );
   if( pk_size != info.public_key_size || sig_size != info.signature_size || ctx_size > 255 )
      return false;
   if( is_mldsa( s ) )
   {
      const int rc = ( s == scheme::ml_dsa_65 ) ? fc_pq_mldsa65_verify( sig, msg, msg_size, ctx, ctx_size, pk )
                                                : fc_pq_mldsa87_verify( sig, msg, msg_size, ctx, ctx_size, pk );
      return rc == 0;
   }
   return slh_verify( msg, msg_size, sig, sig_size, ctx, ctx_size, pk, slh_params( s ) ) == 1;
}

bool openssl_verify( scheme s, const unsigned char* pk, size_t pk_size,
                     const unsigned char* msg, size_t msg_size,
                     const unsigned char* ctx, size_t ctx_size,
                     const unsigned char* sig, size_t sig_size )
{
   if( !is_supported( static_cast<uint8_t>( s ) ) )
      return false;
   const auto& info = get_scheme_info( s );
   if( pk_size != info.public_key_size || sig_size != info.signature_size || ctx_size > 255 )
      return false;

   std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
      EVP_PKEY_new_raw_public_key_ex( nullptr, info.name, nullptr, pk, pk_size ), &EVP_PKEY_free );
   if( !key )
      return false;
   std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> pctx(
      EVP_PKEY_CTX_new_from_pkey( nullptr, key.get(), nullptr ), &EVP_PKEY_CTX_free );
   std::unique_ptr<EVP_SIGNATURE, decltype(&EVP_SIGNATURE_free)> alg(
      EVP_SIGNATURE_fetch( nullptr, info.name, nullptr ), &EVP_SIGNATURE_free );
   FC_ASSERT( pctx && alg, "OpenSSL does not provide ${n}", ("n",info.name) );

   OSSL_PARAM params[2] = { OSSL_PARAM_construct_end(), OSSL_PARAM_construct_end() };
   if( ctx_size > 0 )
      params[0] = OSSL_PARAM_construct_octet_string( OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                     const_cast<unsigned char*>( ctx ), ctx_size );
   if( EVP_PKEY_verify_message_init( pctx.get(), alg.get(), params ) != 1 )
      return false;
   static const unsigned char empty = 0;
   return EVP_PKEY_verify( pctx.get(), sig, sig_size, msg_size ? msg : &empty, msg_size ) == 1;
}

void mlkem_keygen_derand( const unsigned char seed[64],
                          std::vector<unsigned char>& pk, std::vector<unsigned char>& sk )
{
   pk.resize( kem::public_key_size );
   sk.resize( kem::secret_key_size );
   FC_ASSERT( fc_pq_mlkem1024_keypair_derand( pk.data(), sk.data(), seed ) == 0, "ML-KEM key generation failed" );
}

void mlkem_encaps_derand( const std::vector<unsigned char>& pk, const unsigned char m[32],
                          std::vector<unsigned char>& ct, std::vector<unsigned char>& ss )
{
   FC_ASSERT( pk.size() == kem::public_key_size, "Invalid ML-KEM public key size" );
   ct.resize( kem::ciphertext_size );
   ss.resize( kem::shared_secret_size );
   FC_ASSERT( fc_pq_mlkem1024_enc_derand( ct.data(), ss.data(), pk.data(), m ) == 0,
              "ML-KEM encapsulation failed (invalid public key?)" );
}

void mlkem_decaps( const std::vector<unsigned char>& sk, const std::vector<unsigned char>& ct,
                   std::vector<unsigned char>& ss )
{
   FC_ASSERT( sk.size() == kem::secret_key_size, "Invalid ML-KEM secret key size" );
   FC_ASSERT( ct.size() == kem::ciphertext_size, "Invalid ML-KEM ciphertext size" );
   ss.resize( kem::shared_secret_size );
   FC_ASSERT( fc_pq_mlkem1024_dec( ss.data(), ct.data(), sk.data() ) == 0, "ML-KEM decapsulation failed" );
}

bool mlkem_check_public_key( const std::vector<unsigned char>& pk )
{
   return pk.size() == kem::public_key_size && fc_pq_mlkem1024_check_pk( pk.data() ) == 0;
}

bool mlkem_check_secret_key( const std::vector<unsigned char>& sk )
{
   return sk.size() == kem::secret_key_size && fc_pq_mlkem1024_check_sk( sk.data() ) == 0;
}

} // namespace detail

// ---------------------------------------------------------------------------------------
// signature / public_key
// ---------------------------------------------------------------------------------------
signature::signature( scheme s, std::vector<char> data ) : _scheme( s ), _data( std::move( data ) )
{
   const auto& info = get_scheme_info( s );
   FC_ASSERT( _data.size() == info.signature_size, "Invalid ${n} signature size ${s}",
              ("n",info.name)("s",_data.size()) );
}

public_key::public_key( scheme s, std::vector<char> data ) : _scheme( s ), _data( std::move( data ) )
{
   const auto& info = get_scheme_info( s );
   FC_ASSERT( _data.size() == info.public_key_size, "Invalid ${n} public key size ${s}",
              ("n",info.name)("s",_data.size()) );
}

commitment_type public_key::commitment()const
{
   FC_ASSERT( valid(), "Empty post-quantum public key" );
   commitment_type c;
   c[0] = static_cast<unsigned char>( commitment_prefix_base + static_cast<uint8_t>( _scheme ) );
   const fc::sha256 h = sha3_256( _data.data(), _data.size() );
   std::copy( reinterpret_cast<const unsigned char*>( h.data() ),
              reinterpret_cast<const unsigned char*>( h.data() ) + 32, c.begin() + 1 );
   return c;
}

bool public_key::verify( const fc::sha256& digest, const signature& sig )const
{
   if( !valid() || !sig.valid() || sig.get_scheme() != _scheme )
      return false;
   const auto* msg = reinterpret_cast<const unsigned char*>( digest.data() );
   bool primary = detail::primary_verify( _scheme, uchar( _data ), _data.size(), msg, 32,
                                          nullptr, 0, uchar( sig.data() ), sig.data().size() );
#ifdef FC_PQ_DUAL_VERIFY
   bool secondary = detail::openssl_verify( _scheme, uchar( _data ), _data.size(), msg, 32,
                                            nullptr, 0, uchar( sig.data() ), sig.data().size() );
#ifdef FC_PQ_FAULT_INJECTION
   switch( static_cast<testing::verifier_fault>( g_fault.load() ) )
   {
      case testing::verifier_fault::flip_primary: primary = !primary;     break;
      case testing::verifier_fault::flip_openssl: secondary = !secondary; break;
      default: break;
   }
#endif
   if( primary != secondary )
   {
      ++g_disagreements;
      // A disagreement means a bug or an attack. The signature is treated as invalid
      // on every node (deterministic), and the event must be reported.
      elog( "Post-quantum verifier disagreement for ${n}: primary=${p} openssl=${o} digest=${d}",
            ("n",get_scheme_info( _scheme ).name)("p",primary)("o",secondary)("d",digest) );
      return false;
   }
   return primary && secondary;
#else
   return primary;
#endif
}

// ---------------------------------------------------------------------------------------
// private_key
// ---------------------------------------------------------------------------------------
private_key::~private_key() { wipe(); }

private_key::private_key( const private_key& o )
   : _scheme( o._scheme ), _seed( o._seed ), _secret( o._secret ), _public_key( o._public_key ) {}

private_key::private_key( private_key&& o ) noexcept
   : _scheme( o._scheme ), _seed( o._seed ), _secret( std::move( o._secret ) ),
     _public_key( std::move( o._public_key ) )
{
   o.wipe();
}

private_key& private_key::operator=( const private_key& o )
{
   if( this != &o )
   {
      wipe();
      _scheme = o._scheme; _seed = o._seed; _secret = o._secret; _public_key = o._public_key;
   }
   return *this;
}

private_key& private_key::operator=( private_key&& o ) noexcept
{
   if( this != &o )
   {
      wipe();
      _scheme = o._scheme; _seed = o._seed; _secret = std::move( o._secret );
      _public_key = std::move( o._public_key );
      o.wipe();
   }
   return *this;
}

void private_key::wipe()
{
   if( !_secret.empty() )
      OPENSSL_cleanse( _secret.data(), _secret.size() );
   _secret.clear();
   OPENSSL_cleanse( _seed.data(), fc::sha256::data_size() );
   _scheme = scheme::unknown;
}

private_key private_key::generate( scheme s )
{
   seed_type seed;
   random_bytes( reinterpret_cast<unsigned char*>( seed.data() ), fc::sha256::data_size() );
   private_key k = from_seed( s, seed );
   OPENSSL_cleanse( seed.data(), fc::sha256::data_size() );
   return k;
}

private_key private_key::from_seed( scheme s, const seed_type& seed )
{
   const auto& info = get_scheme_info( s );
   private_key k;
   std::vector<unsigned char> pk;
   const auto* seed_bytes = reinterpret_cast<const unsigned char*>( seed.data() );
   if( is_mldsa( s ) )
   {
      detail::mldsa_keygen_internal( s, seed_bytes, pk, k._secret );
   }
   else
   {
      // Expand the 32-byte seed into SK.seed || SK.prf || PK.seed (3n bytes).
      const size_t n = slh_n( s );
      auto material = hkdf_sha512( seed_bytes, fc::sha256::data_size(),
                                   std::string( "BTS-PQ/SLH-DSA-KEYGEN/" ) + info.name, 3 * n );
      std::vector<unsigned char> sk_seed( material.begin(), material.begin() + n );
      std::vector<unsigned char> sk_prf( material.begin() + n, material.begin() + 2 * n );
      std::vector<unsigned char> pk_seed( material.begin() + 2 * n, material.end() );
      detail::slhdsa_keygen_internal( s, sk_seed, sk_prf, pk_seed, pk, k._secret );
      OPENSSL_cleanse( material.data(), material.size() );
      OPENSSL_cleanse( sk_seed.data(), sk_seed.size() );
      OPENSSL_cleanse( sk_prf.data(), sk_prf.size() );
   }
   k._scheme = s;
   k._seed = seed;
   k._public_key = public_key( s, std::vector<char>( pk.begin(), pk.end() ) );
   return k;
}

signature private_key::sign( const fc::sha256& digest )const
{
   FC_ASSERT( valid(), "Empty post-quantum private key" );
   const auto* d = reinterpret_cast<const unsigned char*>( digest.data() );
   const std::vector<unsigned char> msg( d, d + 32 );
   // Hedged signing: fresh randomness (32 bytes for ML-DSA, n bytes for SLH-DSA).
   std::array<unsigned char, 32> rnd{};
   random_bytes( rnd.data(), is_mldsa( _scheme ) ? 32 : slh_n( _scheme ) );
   auto sig = detail::primary_sign( _scheme, _secret, msg, {}, rnd.data() );
   OPENSSL_cleanse( rnd.data(), rnd.size() );
   return signature( _scheme, std::vector<char>( sig.begin(), sig.end() ) );
}

// ---------------------------------------------------------------------------------------
// Derivation, commitments, canaries
// ---------------------------------------------------------------------------------------
seed_type derive_seed( const std::vector<char>& master_seed, scheme s, const std::string& role, uint32_t index )
{
   FC_ASSERT( master_seed.size() >= 32, "Master seed must have at least 32 bytes" );
   const auto& info = get_scheme_info( s );
   const std::string label = std::string( "BTS-PQ/" ) + info.name + "/" + role + "/" + std::to_string( index );
   auto out = hkdf_sha512( uchar( master_seed ), master_seed.size(), label, 32 );
   seed_type seed;
   std::copy( out.begin(), out.end(), reinterpret_cast<unsigned char*>( seed.data() ) );
   OPENSSL_cleanse( out.data(), out.size() );
   return seed;
}

recovery_commitment_type recovery_commitment( const public_key& pk, const std::vector<char>& salt )
{
   FC_ASSERT( pk.valid(), "Empty post-quantum public key" );
   std::vector<char> buf( pk.data() );
   buf.insert( buf.end(), salt.begin(), salt.end() );
   const fc::sha256 h2 = fc::sha256::hash( buf.data(), static_cast<uint32_t>( buf.size() ) );
   const fc::sha256 h3 = sha3_256( buf.data(), buf.size() );
   recovery_commitment_type c;
   std::copy( reinterpret_cast<const unsigned char*>( h2.data() ),
              reinterpret_cast<const unsigned char*>( h2.data() ) + 32, c.begin() );
   std::copy( reinterpret_cast<const unsigned char*>( h3.data() ),
              reinterpret_cast<const unsigned char*>( h3.data() ) + 32, c.begin() + 32 );
   return c;
}

public_key canary_public_key( scheme s, const std::string& published_seed )
{
   const auto& info = get_scheme_info( s );
   const std::string input = std::string( "BTS-PQ-CANARY/" ) + info.name + "/" + published_seed;
   const auto out = openssl_digest( "SHAKE256", reinterpret_cast<const unsigned char*>( input.data() ),
                                    input.size(), info.public_key_size );
   return public_key( s, std::vector<char>( out.begin(), out.end() ) );
}

uint64_t verifier_disagreement_count() { return g_disagreements.load(); }

namespace {
   using pkey_ptr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

   /// secp256k1 EVP_PKEY from a compressed public key and, optionally, the secret scalar.
   pkey_ptr secp256k1_pkey( const fc::ecc::public_key_data& pub, const fc::sha256* secret )
   {
      std::unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)> bld( OSSL_PARAM_BLD_new(), &OSSL_PARAM_BLD_free );
      std::unique_ptr<BIGNUM, decltype(&BN_clear_free)> priv( nullptr, &BN_clear_free );
      FC_ASSERT( bld );
      FC_ASSERT( OSSL_PARAM_BLD_push_utf8_string( bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, "secp256k1", 0 ) == 1 );
      FC_ASSERT( OSSL_PARAM_BLD_push_octet_string( bld.get(), OSSL_PKEY_PARAM_PUB_KEY, pub.data(), pub.size() ) == 1 );
      if( secret != nullptr )
      {
         priv.reset( BN_secure_new() );
         FC_ASSERT( priv && BN_bin2bn( reinterpret_cast<const unsigned char*>( secret->data() ), 32, priv.get() ) );
         BN_set_flags( priv.get(), BN_FLG_CONSTTIME );
         FC_ASSERT( OSSL_PARAM_BLD_push_BN( bld.get(), OSSL_PKEY_PARAM_PRIV_KEY, priv.get() ) == 1 );
      }
      std::unique_ptr<OSSL_PARAM, decltype(&OSSL_PARAM_free)> params( OSSL_PARAM_BLD_to_param( bld.get() ),
                                                                            &OSSL_PARAM_free );
      std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx( EVP_PKEY_CTX_new_from_name( nullptr, "EC", nullptr ),
                                                                       &EVP_PKEY_CTX_free );
      FC_ASSERT( params && ctx && EVP_PKEY_fromdata_init( ctx.get() ) == 1 );
      EVP_PKEY* key = nullptr;
      FC_ASSERT( EVP_PKEY_fromdata( ctx.get(), &key, secret ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params.get() ) == 1,
                 "Invalid secp256k1 key" );
      return pkey_ptr( key, &EVP_PKEY_free );
   }
}

fc::sha512 ecdh_shared_secret( const fc::ecc::private_key& own, const fc::ecc::public_key& peer )
{
   FC_ASSERT( peer.valid(), "Empty ECDH peer key" );
   const auto peer_data = peer.serialize();
   FC_ASSERT( secp256k1_ec_pubkey_verify( fc::ecc::detail::_get_context(), peer_data.data(),
                                          static_cast<int>( peer_data.size() ) ) == 1, "Invalid ECDH peer key" );
   fc::sha256 secret = own.get_secret();
   auto own_key = secp256k1_pkey( own.get_public_key().serialize(), &secret );
   OPENSSL_cleanse( secret.data(), secret.data_size() );
   auto peer_key = secp256k1_pkey( peer_data, nullptr );

   std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx( EVP_PKEY_CTX_new_from_pkey( nullptr, own_key.get(), nullptr ),
                                                                    &EVP_PKEY_CTX_free );
   FC_ASSERT( ctx && EVP_PKEY_derive_init( ctx.get() ) == 1 );
   FC_ASSERT( EVP_PKEY_derive_set_peer_ex( ctx.get(), peer_key.get(), 1 ) == 1, "Invalid ECDH peer key" );
   unsigned char x[32];
   size_t len = sizeof( x );
   FC_ASSERT( EVP_PKEY_derive( ctx.get(), x, &len ) == 1 && len == 32, "ECDH failed" );
   const fc::sha512 result = fc::sha512::hash( reinterpret_cast<const char*>( x ), 32 );
   OPENSSL_cleanse( x, sizeof( x ) );
   return result;
}

namespace detail {
fc::sha512 ecdh_shared_secret_vartime_reference( const fc::ecc::private_key& own, const fc::ecc::public_key& peer )
{
   FC_ASSERT( peer.valid(), "Empty ECDH peer key" );
   fc::ecc::public_key_data pub = peer.serialize();
   fc::sha256 secret = own.get_secret();
   const int ok = secp256k1_ec_pubkey_tweak_mul( fc::ecc::detail::_get_context(), pub.data(),
                                                 static_cast<int>( pub.size() ),
                                                 reinterpret_cast<const unsigned char*>( secret.data() ) );
   OPENSSL_cleanse( secret.data(), secret.data_size() );
   FC_ASSERT( ok == 1, "ECDH failed" );
   return fc::sha512::hash( reinterpret_cast<const char*>( pub.data() ) + 1, pub.size() - 1 );
}
} // namespace detail

double estimate_password_entropy_bits( const std::string& password )
{
   bool lower = false, upper = false, digit = false, symbol = false, other = false;
   std::set<unsigned char> distinct;
   for( unsigned char c : password )
   {
      distinct.insert( c );
      if( c >= 'a' && c <= 'z' )      lower = true;
      else if( c >= 'A' && c <= 'Z' ) upper = true;
      else if( c >= '0' && c <= '9' ) digit = true;
      else if( c >= 0x20 && c < 0x7f ) symbol = true;
      else                            other = true;
   }
   const double pool = ( lower ? 26 : 0 ) + ( upper ? 26 : 0 ) + ( digit ? 10 : 0 ) + ( symbol ? 33 : 0 )
                       + ( other ? 128 : 0 );
   if( pool <= 1 )
      return 0;
   const double effective_length = std::min<double>( password.size(), 2.0 * distinct.size() );
   return effective_length * std::log2( pool );
}

namespace detail {
std::vector<unsigned char> argon2id( const std::vector<unsigned char>& password, const std::vector<unsigned char>& salt,
                                     const std::vector<unsigned char>& secret, const std::vector<unsigned char>& associated_data,
                                     uint32_t iterations, uint32_t memory_kib, uint32_t lanes, size_t out_len )
{
   FC_ASSERT( salt.size() >= 8, "Argon2 salt must have at least 8 bytes" );
   std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)> kdf( EVP_KDF_fetch( nullptr, "ARGON2ID", nullptr ), &EVP_KDF_free );
   FC_ASSERT( kdf, "OpenSSL ARGON2ID unavailable" );
   std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> ctx( EVP_KDF_CTX_new( kdf.get() ), &EVP_KDF_CTX_free );
   FC_ASSERT( ctx );
   uint32_t threads = 1;   // lanes are computed sequentially; no OpenSSL thread pool needed
   std::vector<OSSL_PARAM> params;
   params.push_back( OSSL_PARAM_construct_octet_string( OSSL_KDF_PARAM_PASSWORD,
                        const_cast<unsigned char*>( password.data() ), password.size() ) );
   params.push_back( OSSL_PARAM_construct_octet_string( OSSL_KDF_PARAM_SALT,
                        const_cast<unsigned char*>( salt.data() ), salt.size() ) );
   if( !secret.empty() )
      params.push_back( OSSL_PARAM_construct_octet_string( OSSL_KDF_PARAM_SECRET,
                           const_cast<unsigned char*>( secret.data() ), secret.size() ) );
   if( !associated_data.empty() )
      params.push_back( OSSL_PARAM_construct_octet_string( OSSL_KDF_PARAM_ARGON2_AD,
                           const_cast<unsigned char*>( associated_data.data() ), associated_data.size() ) );
   params.push_back( OSSL_PARAM_construct_uint32( OSSL_KDF_PARAM_ITER, &iterations ) );
   params.push_back( OSSL_PARAM_construct_uint32( OSSL_KDF_PARAM_ARGON2_MEMCOST, &memory_kib ) );
   params.push_back( OSSL_PARAM_construct_uint32( OSSL_KDF_PARAM_ARGON2_LANES, &lanes ) );
   params.push_back( OSSL_PARAM_construct_uint32( OSSL_KDF_PARAM_THREADS, &threads ) );
   params.push_back( OSSL_PARAM_construct_end() );
   std::vector<unsigned char> out( out_len );
   FC_ASSERT( EVP_KDF_derive( ctx.get(), out.data(), out.size(), params.data() ) == 1, "Argon2id failed" );
   return out;
}
}

std::vector<char> light_profile_master_seed( const std::string& password, const std::string& account_name,
                                             const argon2id_params& params )
{
   FC_ASSERT( params.memory_kib >= argon2id_min_memory_kib && params.iterations >= argon2id_min_iterations
              && params.lanes >= 1 && params.lanes <= 16, "Argon2id parameters below the light-profile minimum" );
   FC_ASSERT( estimate_password_entropy_bits( password ) >= light_profile_min_password_bits,
              "Password too weak for the light profile (needs an estimated ${b} bits)",
              ("b",light_profile_min_password_bits) );
   FC_ASSERT( !account_name.empty(), "Account name required as salt" );
   const std::string salt = "BTS-PQ-LIGHT/v1/" + account_name;
   std::vector<unsigned char> pw( password.begin(), password.end() );
   auto out = detail::argon2id( pw, std::vector<unsigned char>( salt.begin(), salt.end() ), {}, {},
                                params.iterations, params.memory_kib, params.lanes, 64 );
   OPENSSL_cleanse( pw.data(), pw.size() );
   std::vector<char> seed( out.begin(), out.end() );
   OPENSSL_cleanse( out.data(), out.size() );
   return seed;
}

#ifdef FC_PQ_FAULT_INJECTION
namespace testing {
void set_verifier_fault( verifier_fault f )
{
   wlog( "fc::pq fault injection active: ${f}", ("f",static_cast<int>( f )) );
   g_fault.store( static_cast<int>( f ) );
}
}
#endif

fc::ecc::public_key ecdsa_canary_public_key( const std::string& published_seed )
{
   for( uint32_t counter = 0; counter < 1024; ++counter )
   {
      const std::string input = "BTS-PQ-CANARY/secp256k1/" + published_seed + "/" + std::to_string( counter );
      const fc::sha256 x = fc::sha256::hash( input );
      fc::ecc::public_key_data data;
      data[0] = 0x02;
      std::copy( reinterpret_cast<const unsigned char*>( x.data() ),
                 reinterpret_cast<const unsigned char*>( x.data() ) + 32, data.begin() + 1 );
      // Accepts only x < p with x^3 + 7 a square mod p, i.e. a point on the curve.
      if( secp256k1_ec_pubkey_verify( fc::ecc::detail::_get_context(), data.data(),
                                      static_cast<int>( data.size() ) ) == 1 )
         return fc::ecc::public_key( data );
   }
   // Each try succeeds with probability ~1/2; 1024 failures do not happen in practice.
   FC_THROW_EXCEPTION( fc::assert_exception, "No canary point found" );
}

// ---------------------------------------------------------------------------------------
// ML-KEM-1024
// ---------------------------------------------------------------------------------------
namespace kem {

private_key::~private_key()
{
   if( !_secret.empty() )
      OPENSSL_cleanse( _secret.data(), _secret.size() );
}

private_key private_key::generate()
{
   std::array<unsigned char, keygen_seed_size> seed;
   random_bytes( seed.data(), seed.size() );
   private_key k = from_seed( seed );
   OPENSSL_cleanse( seed.data(), seed.size() );
   return k;
}

private_key private_key::from_seed( const std::array<unsigned char, keygen_seed_size>& seed )
{
   private_key k;
   std::vector<unsigned char> pk;
   detail::mlkem_keygen_derand( seed.data(), pk, k._secret );
   k._public_key.assign( pk.begin(), pk.end() );
   return k;
}

fc::sha256 private_key::decapsulate( const std::vector<char>& ciphertext )const
{
   FC_ASSERT( valid(), "Empty ML-KEM private key" );
   std::vector<unsigned char> ss;
   detail::mlkem_decaps( _secret, std::vector<unsigned char>( ciphertext.begin(), ciphertext.end() ), ss );
   fc::sha256 result;
   std::copy( ss.begin(), ss.end(), reinterpret_cast<unsigned char*>( result.data() ) );
   OPENSSL_cleanse( ss.data(), ss.size() );
   return result;
}

encapsulation encapsulate( const std::vector<char>& public_key )
{
   FC_ASSERT( public_key.size() == public_key_size, "Invalid ML-KEM public key size" );
   const std::vector<unsigned char> pk( public_key.begin(), public_key.end() );
   FC_ASSERT( detail::mlkem_check_public_key( pk ), "Invalid ML-KEM public key" );
   std::array<unsigned char, encaps_seed_size> m;
   random_bytes( m.data(), m.size() );
   std::vector<unsigned char> ct, ss;
   detail::mlkem_encaps_derand( pk, m.data(), ct, ss );
   OPENSSL_cleanse( m.data(), m.size() );
   encapsulation e;
   e.ciphertext.assign( ct.begin(), ct.end() );
   std::copy( ss.begin(), ss.end(), reinterpret_cast<unsigned char*>( e.shared_secret.data() ) );
   OPENSSL_cleanse( ss.data(), ss.size() );
   return e;
}

} // namespace kem

// ---------------------------------------------------------------------------------------
// Hybrid KEM (plan section 4.2)
// ---------------------------------------------------------------------------------------
namespace hybrid {

bool is_supported( component c )
{
   return c == component::ecdh_secp256k1 || c == component::ml_kem_1024;
}

size_t ciphertext_size( component c )
{
   switch( c )
   {
      case component::ecdh_secp256k1: return 33;
      case component::ml_kem_1024:    return kem::ciphertext_size;
      default: FC_THROW_EXCEPTION( fc::assert_exception, "Unsupported hybrid KEM component ${c}",
                                   ("c",static_cast<uint32_t>( c )) );
   }
}

std::vector<component> public_key::components()const
{
   std::vector<component> result;
   if( ecdh.valid() )
      result.push_back( component::ecdh_secp256k1 );
   result.push_back( component::ml_kem_1024 );
   return result;
}

namespace {
   void check_public_key( const public_key& pk )
   {
      FC_ASSERT( pk.mlkem.size() == kem::public_key_size, "Hybrid key needs an ML-KEM-1024 component" );
      if( pk.ecdh.valid() )
         FC_ASSERT( pk.ecdh->valid(), "Empty ECDH component" );
   }
}

fc::sha256 public_key::commitment()const
{
   check_public_key( *this );
   std::vector<char> buf;
   const std::string label = "BTS-KEM-v2/PK";
   buf.insert( buf.end(), label.begin(), label.end() );
   if( ecdh.valid() )
   {
      buf.push_back( static_cast<char>( component::ecdh_secp256k1 ) );
      const auto data = ecdh->serialize();
      buf.insert( buf.end(), data.begin(), data.end() );
   }
   buf.push_back( static_cast<char>( component::ml_kem_1024 ) );
   buf.insert( buf.end(), mlkem.begin(), mlkem.end() );
   return sha3_256( buf.data(), buf.size() );
}

private_key private_key::generate( bool with_ecdh )
{
   private_key k;
   if( with_ecdh )
      k._ecdh = fc::ecc::private_key::generate();
   k._mlkem = kem::private_key::generate();
   return k;
}

private_key private_key::from_parts( const fc::optional<fc::ecc::private_key>& ecdh, const kem::private_key& mlkem )
{
   FC_ASSERT( mlkem.valid(), "Hybrid key needs an ML-KEM-1024 component" );
   private_key k;
   k._ecdh = ecdh;
   k._mlkem = mlkem;
   return k;
}

private_key private_key::derive( const std::vector<char>& master_seed, const std::string& role,
                                 uint32_t index, bool with_ecdh )
{
   FC_ASSERT( master_seed.size() >= 32, "Master seed must have at least 32 bytes" );
   const std::string suffix = "/" + role + "/" + std::to_string( index );
   private_key k;
   if( with_ecdh )
   {
      auto ecdh = hkdf_sha512( uchar( master_seed ), master_seed.size(), "BTS-PQ/secp256k1-ECDH" + suffix, 32 );
      fc::sha256 secret;
      std::copy( ecdh.begin(), ecdh.end(), reinterpret_cast<unsigned char*>( secret.data() ) );
      k._ecdh = fc::ecc::private_key::regenerate( secret );
      OPENSSL_cleanse( ecdh.data(), ecdh.size() );
      OPENSSL_cleanse( secret.data(), secret.data_size() );
   }
   auto seed = hkdf_sha512( uchar( master_seed ), master_seed.size(), "BTS-PQ/ML-KEM-1024" + suffix, 64 );
   std::array<unsigned char, kem::keygen_seed_size> kseed;
   std::copy( seed.begin(), seed.end(), kseed.begin() );
   k._mlkem = kem::private_key::from_seed( kseed );
   OPENSSL_cleanse( seed.data(), seed.size() );
   OPENSSL_cleanse( kseed.data(), kseed.size() );
   return k;
}

public_key private_key::get_public_key()const
{
   FC_ASSERT( _mlkem.valid(), "Empty hybrid private key" );
   public_key pk;
   if( _ecdh.valid() )
      pk.ecdh = _ecdh->get_public_key();
   pk.mlkem = _mlkem.get_public_key();
   return pk;
}

} // namespace hybrid

namespace detail {

hybrid::key_type hybrid_combine( const std::vector<std::pair<hybrid::component, std::vector<unsigned char>>>& shared_secrets,
                                 const std::vector<hybrid::component_ciphertext>& ciphertexts,
                                 const fc::sha256& recipient_commitment )
{
   FC_ASSERT( !shared_secrets.empty() && shared_secrets.size() == ciphertexts.size() );
   std::vector<unsigned char> ikm;
   std::string info = "BTS-KEM-v2";
   for( size_t i = 0; i < ciphertexts.size(); ++i )
   {
      FC_ASSERT( shared_secrets[i].first == ciphertexts[i].id );
      FC_ASSERT( i == 0 || ciphertexts[i - 1].id < ciphertexts[i].id, "Components must be in ascending order" );
      ikm.insert( ikm.end(), shared_secrets[i].second.begin(), shared_secrets[i].second.end() );
      info.push_back( static_cast<char>( ciphertexts[i].id ) );
      info.append( ciphertexts[i].data.begin(), ciphertexts[i].data.end() );
   }
   info.append( recipient_commitment.data(), recipient_commitment.data_size() );
   auto out = hkdf_sha512( ikm.data(), ikm.size(), info, hybrid::key_size );
   OPENSSL_cleanse( ikm.data(), ikm.size() );
   hybrid::key_type k;
   std::copy( out.begin(), out.end(), k.begin() );
   OPENSSL_cleanse( out.data(), out.size() );
   return k;
}

hybrid::encapsulation hybrid_encapsulate_derand( const hybrid::public_key& recipient,
                                                 const fc::sha256& ecdh_ephemeral_secret,
                                                 const std::array<unsigned char, 32>& mlkem_m )
{
   hybrid::check_public_key( recipient );
   std::vector<std::pair<hybrid::component, std::vector<unsigned char>>> secrets;
   hybrid::encapsulation enc;
   if( recipient.ecdh.valid() )
   {
      const auto eph = fc::ecc::private_key::regenerate( ecdh_ephemeral_secret );
      const auto eph_pub = eph.get_public_key().serialize();
      const fc::sha512 ss = ecdh_shared_secret( eph, *recipient.ecdh );   // constant time
      secrets.emplace_back( hybrid::component::ecdh_secp256k1,
                            std::vector<unsigned char>( reinterpret_cast<const unsigned char*>( ss.data() ),
                                                        reinterpret_cast<const unsigned char*>( ss.data() ) + 64 ) );
      enc.ciphertexts.push_back( { hybrid::component::ecdh_secp256k1,
                                   std::vector<char>( eph_pub.begin(), eph_pub.end() ) } );
   }
   const std::vector<unsigned char> pk( recipient.mlkem.begin(), recipient.mlkem.end() );
   FC_ASSERT( mlkem_check_public_key( pk ), "Invalid ML-KEM public key" );
   std::vector<unsigned char> ct, ss;
   mlkem_encaps_derand( pk, mlkem_m.data(), ct, ss );
   secrets.emplace_back( hybrid::component::ml_kem_1024, ss );
   OPENSSL_cleanse( ss.data(), ss.size() );
   enc.ciphertexts.push_back( { hybrid::component::ml_kem_1024, std::vector<char>( ct.begin(), ct.end() ) } );

   enc.key = hybrid_combine( secrets, enc.ciphertexts, recipient.commitment() );
   for( auto& s : secrets )
      OPENSSL_cleanse( s.second.data(), s.second.size() );
   return enc;
}

} // namespace detail

namespace hybrid {

encapsulation encapsulate( const public_key& recipient )
{
   fc::sha256 eph;
   std::array<unsigned char, 32> m;
   random_bytes( reinterpret_cast<unsigned char*>( eph.data() ), eph.data_size() );
   random_bytes( m.data(), m.size() );
   auto enc = detail::hybrid_encapsulate_derand( recipient, eph, m );
   OPENSSL_cleanse( eph.data(), eph.data_size() );
   OPENSSL_cleanse( m.data(), m.size() );
   return enc;
}

key_type decapsulate( const private_key& recipient, const std::vector<component_ciphertext>& ciphertexts )
{
   const public_key own = recipient.get_public_key();
   const auto expected = own.components();
   FC_ASSERT( ciphertexts.size() == expected.size(), "Hybrid KEM components do not match the recipient key" );
   std::vector<std::pair<component, std::vector<unsigned char>>> secrets;
   for( size_t i = 0; i < ciphertexts.size(); ++i )
   {
      const auto& c = ciphertexts[i];
      FC_ASSERT( c.id == expected[i], "Hybrid KEM components do not match the recipient key" );
      FC_ASSERT( c.data.size() == ciphertext_size( c.id ), "Invalid hybrid KEM ciphertext size" );
      if( c.id == component::ecdh_secp256k1 )
      {
         fc::ecc::public_key_data data;
         std::copy( c.data.begin(), c.data.end(), data.begin() );
         FC_ASSERT( secp256k1_ec_pubkey_verify( fc::ecc::detail::_get_context(), data.data(),
                                                static_cast<int>( data.size() ) ) == 1,
                    "Invalid ephemeral ECDH key" );
         const fc::sha512 ss = ecdh_shared_secret( *recipient.ecdh(), fc::ecc::public_key( data ) );
         secrets.emplace_back( c.id, std::vector<unsigned char>( reinterpret_cast<const unsigned char*>( ss.data() ),
                                                                 reinterpret_cast<const unsigned char*>( ss.data() ) + 64 ) );
      }
      else
      {
         const fc::sha256 ss = recipient.mlkem().decapsulate( c.data );   // implicit rejection
         secrets.emplace_back( c.id, std::vector<unsigned char>( reinterpret_cast<const unsigned char*>( ss.data() ),
                                                                 reinterpret_cast<const unsigned char*>( ss.data() ) + 32 ) );
      }
   }
   auto k = detail::hybrid_combine( secrets, ciphertexts, own.commitment() );
   for( auto& s : secrets )
      OPENSSL_cleanse( s.second.data(), s.second.size() );
   return k;
}

namespace {
   using cipher_ctx_ptr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

   cipher_ctx_ptr gcm_init( bool encrypt, const key_type& k )
   {
      cipher_ctx_ptr ctx( EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free );
      FC_ASSERT( ctx );
      const unsigned char* key = k.data();
      const unsigned char* nonce = k.data() + aes_key_size;
      if( encrypt )
         FC_ASSERT( EVP_EncryptInit_ex2( ctx.get(), EVP_aes_256_gcm(), key, nonce, nullptr ) == 1 );
      else
         FC_ASSERT( EVP_DecryptInit_ex2( ctx.get(), EVP_aes_256_gcm(), key, nonce, nullptr ) == 1 );
      return ctx;
   }

   void gcm_aad( EVP_CIPHER_CTX* ctx, const std::vector<char>& aad, bool encrypt )
   {
      if( aad.empty() )
         return;
      int len = 0;
      FC_ASSERT( aad.size() <= static_cast<size_t>( std::numeric_limits<int>::max() ) );
      const int rc = encrypt ? EVP_EncryptUpdate( ctx, nullptr, &len, uchar( aad ), static_cast<int>( aad.size() ) )
                             : EVP_DecryptUpdate( ctx, nullptr, &len, uchar( aad ), static_cast<int>( aad.size() ) );
      FC_ASSERT( rc == 1 );
   }
}

sealed_message seal( const public_key& recipient, const std::vector<char>& plaintext, const std::vector<char>& aad )
{
   FC_ASSERT( plaintext.size() <= static_cast<size_t>( std::numeric_limits<int>::max() ) );
   auto enc = encapsulate( recipient );
   sealed_message m;
   m.kem_ciphertexts = std::move( enc.ciphertexts );
   auto ctx = gcm_init( true, enc.key );
   gcm_aad( ctx.get(), aad, true );
   m.ciphertext.resize( plaintext.size() );
   int len = 0, total = 0;
   if( !plaintext.empty() )
   {
      FC_ASSERT( EVP_EncryptUpdate( ctx.get(), reinterpret_cast<unsigned char*>( m.ciphertext.data() ), &len,
                                    uchar( plaintext ), static_cast<int>( plaintext.size() ) ) == 1 );
      total = len;
   }
   unsigned char final_block[16];
   FC_ASSERT( EVP_EncryptFinal_ex( ctx.get(), final_block, &len ) == 1 && len == 0 );
   FC_ASSERT( static_cast<size_t>( total ) == plaintext.size() );
   FC_ASSERT( EVP_CIPHER_CTX_ctrl( ctx.get(), EVP_CTRL_GCM_GET_TAG, tag_size, m.tag.data() ) == 1 );
   return m;
}

std::vector<char> open( const private_key& recipient, const sealed_message& msg, const std::vector<char>& aad )
{
   FC_ASSERT( msg.ciphertext.size() <= static_cast<size_t>( std::numeric_limits<int>::max() ) );
   const auto k = decapsulate( recipient, msg.kem_ciphertexts );
   auto ctx = gcm_init( false, k );
   gcm_aad( ctx.get(), aad, false );
   std::vector<char> plaintext( msg.ciphertext.size() );
   int len = 0;
   if( !msg.ciphertext.empty() )
      FC_ASSERT( EVP_DecryptUpdate( ctx.get(), reinterpret_cast<unsigned char*>( plaintext.data() ), &len,
                                    uchar( msg.ciphertext ), static_cast<int>( msg.ciphertext.size() ) ) == 1 );
   auto tag = msg.tag;
   FC_ASSERT( EVP_CIPHER_CTX_ctrl( ctx.get(), EVP_CTRL_GCM_SET_TAG, tag_size, tag.data() ) == 1 );
   unsigned char final_block[16];
   if( EVP_DecryptFinal_ex( ctx.get(), final_block, &len ) != 1 )
   {
      OPENSSL_cleanse( plaintext.data(), plaintext.size() );
      FC_THROW_EXCEPTION( fc::assert_exception, "Hybrid message authentication failed" );
   }
   return plaintext;
}

} // namespace hybrid

} } // fc::pq

// ---------------------------------------------------------------------------------------
// Variant conversion: "<scheme name>:<hex>"
// ---------------------------------------------------------------------------------------
namespace fc {

namespace {
   template<typename T>
   void pq_from_string( const std::string& str, pq::scheme& sch, std::vector<char>& data, bool is_signature )
   {
      const auto colon = str.find( ':' );
      FC_ASSERT( colon != std::string::npos, "Expected '<scheme>:<hex>'" );
      const std::string name = str.substr( 0, colon );
      const std::string hex  = str.substr( colon + 1 );
      for( auto s : pq::supported_schemes() )
      {
         const auto& info = pq::get_scheme_info( s );
         if( name == info.name )
         {
            const size_t expected = is_signature ? info.signature_size : info.public_key_size;
            FC_ASSERT( hex.size() == 2 * expected, "Invalid hex length for ${n}", ("n",name) );
            data.resize( expected );
            FC_ASSERT( fc::from_hex( hex, data.data(), data.size() ) == expected, "Invalid hex" );
            sch = s;
            return;
         }
      }
      FC_THROW_EXCEPTION( fc::assert_exception, "Unknown post-quantum scheme ${n}", ("n",name) );
   }
}

void to_variant( const pq::public_key& var, variant& vo, uint32_t max_depth )
{
   FC_ASSERT( var.valid(), "Empty post-quantum public key" );
   vo = std::string( pq::get_scheme_info( var.get_scheme() ).name ) + ":" + fc::to_hex( var.data() );
}

void from_variant( const variant& var, pq::public_key& vo, uint32_t max_depth )
{
   pq::scheme sch; std::vector<char> data;
   pq_from_string<pq::public_key>( var.as_string(), sch, data, false );
   vo = pq::public_key( sch, std::move( data ) );
}

void to_variant( const pq::signature& var, variant& vo, uint32_t max_depth )
{
   FC_ASSERT( var.valid(), "Empty post-quantum signature" );
   vo = std::string( pq::get_scheme_info( var.get_scheme() ).name ) + ":" + fc::to_hex( var.data() );
}

void from_variant( const variant& var, pq::signature& vo, uint32_t max_depth )
{
   pq::scheme sch; std::vector<char> data;
   pq_from_string<pq::signature>( var.as_string(), sch, data, true );
   vo = pq::signature( sch, std::move( data ) );
}

} // namespace fc
