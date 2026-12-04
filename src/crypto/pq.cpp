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
#include <openssl/params.h>
#include <openssl/rand.h>

#include <algorithm>
#include <limits>
#include <memory>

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
   const bool primary = detail::primary_verify( _scheme, uchar( _data ), _data.size(), msg, 32,
                                                nullptr, 0, uchar( sig.data() ), sig.data().size() );
#ifdef FC_PQ_DUAL_VERIFY
   const bool secondary = detail::openssl_verify( _scheme, uchar( _data ), _data.size(), msg, 32,
                                                  nullptr, 0, uchar( sig.data() ), sig.data().size() );
   if( primary != secondary )
   {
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
