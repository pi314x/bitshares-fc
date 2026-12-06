/*
 * Tests for fc::pq (post-quantum signatures and ML-KEM).
 *
 * - NIST ACVP vectors (subset, see crypto/pq_vectors/README.md) for every parameter set
 *   BitShares uses, checked against the vendored implementations and OpenSSL.
 * - Cross-checks between the vendored implementations and OpenSSL >= 3.5.
 * - API behaviour: round trips, malformed input, serialization, derivation.
 */
#include <boost/test/unit_test.hpp>

#include <fc/crypto/hex.hpp>
#include <fc/crypto/pq.hpp>
#include <fc/exception/exception.hpp>
#include <fc/io/raw.hpp>
#include <fc/variant.hpp>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include <fstream>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#ifndef FC_PQ_VECTOR_DIR
#error "FC_PQ_VECTOR_DIR must point to tests/crypto/pq_vectors"
#endif

using namespace fc::pq;
using bytes = std::vector<unsigned char>;

namespace {

   using record = std::map<std::string, std::string>;

   std::vector<record> load_vectors( const std::string& file )
   {
      std::ifstream in( std::string( FC_PQ_VECTOR_DIR ) + "/" + file );
      BOOST_REQUIRE_MESSAGE( in.good(), "cannot open test vector file " << file );
      std::vector<record> result;
      std::string line;
      while( std::getline( in, line ) )
      {
         if( line.empty() || line[0] == '#' )
            continue;
         if( line == "---" )
         {
            result.emplace_back();
            continue;
         }
         BOOST_REQUIRE( !result.empty() );
         const auto pos = line.find( ": " );
         BOOST_REQUIRE( pos != std::string::npos );
         result.back()[ line.substr( 0, pos ) ] = line.substr( pos + 2 );
      }
      BOOST_REQUIRE( !result.empty() );
      return result;
   }

   bytes hex( const std::string& h )
   {
      bytes out( h.size() / 2 );
      if( !out.empty() )
         BOOST_REQUIRE_EQUAL( fc::from_hex( h, reinterpret_cast<char*>( out.data() ), out.size() ), out.size() );
      return out;
   }

   scheme scheme_by_name( const std::string& name )
   {
      for( auto s : supported_schemes() )
         if( name == get_scheme_info( s ).name )
            return s;
      BOOST_FAIL( "unknown scheme " << name );
      return scheme::unknown;
   }

   const unsigned char* ptr( const bytes& b )
   {
      static const unsigned char empty = 0;
      return b.empty() ? &empty : b.data();
   }

   bool verify_both( scheme s, const bytes& pk, const bytes& msg, const bytes& ctx, const bytes& sig )
   {
      const bool a = detail::primary_verify( s, ptr( pk ), pk.size(), ptr( msg ), msg.size(),
                                             ptr( ctx ), ctx.size(), ptr( sig ), sig.size() );
      const bool b = detail::openssl_verify( s, ptr( pk ), pk.size(), ptr( msg ), msg.size(),
                                             ptr( ctx ), ctx.size(), ptr( sig ), sig.size() );
      BOOST_CHECK_MESSAGE( a == b, "primary and OpenSSL disagree for " << get_scheme_info( s ).name );
      return a && b;
   }

   bytes to_bytes( const std::vector<char>& v ) { return bytes( v.begin(), v.end() ); }

   fc::sha256 digest_of( const std::string& s ) { return fc::sha256::hash( s ); }

   using pkey_ptr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
   using pctx_ptr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

   /// OpenSSL key pair generated from a seed (ML-DSA: xi, ML-KEM: d || z).
   pkey_ptr openssl_key_from_seed( const char* alg, const char* param, const bytes& seed )
   {
      pctx_ptr ctx( EVP_PKEY_CTX_new_from_name( nullptr, alg, nullptr ), &EVP_PKEY_CTX_free );
      BOOST_REQUIRE( ctx );
      OSSL_PARAM params[] = {
         OSSL_PARAM_construct_octet_string( param, const_cast<unsigned char*>( seed.data() ), seed.size() ),
         OSSL_PARAM_construct_end()
      };
      EVP_PKEY* key = nullptr;
      BOOST_REQUIRE_EQUAL( EVP_PKEY_fromdata_init( ctx.get() ), 1 );
      BOOST_REQUIRE_EQUAL( EVP_PKEY_fromdata( ctx.get(), &key, EVP_PKEY_KEYPAIR, params ), 1 );
      return pkey_ptr( key, &EVP_PKEY_free );
   }

   bytes openssl_raw_public_key( EVP_PKEY* key )
   {
      size_t len = 0;
      BOOST_REQUIRE_EQUAL( EVP_PKEY_get_raw_public_key( key, nullptr, &len ), 1 );
      bytes out( len );
      BOOST_REQUIRE_EQUAL( EVP_PKEY_get_raw_public_key( key, out.data(), &len ), 1 );
      out.resize( len );
      return out;
   }

   bytes openssl_sign( EVP_PKEY* key, const char* alg, const bytes& msg )
   {
      pctx_ptr ctx( EVP_PKEY_CTX_new_from_pkey( nullptr, key, nullptr ), &EVP_PKEY_CTX_free );
      std::unique_ptr<EVP_SIGNATURE, decltype(&EVP_SIGNATURE_free)> sigalg(
         EVP_SIGNATURE_fetch( nullptr, alg, nullptr ), &EVP_SIGNATURE_free );
      BOOST_REQUIRE( ctx && sigalg );
      BOOST_REQUIRE_EQUAL( EVP_PKEY_sign_message_init( ctx.get(), sigalg.get(), nullptr ), 1 );
      size_t len = 0;
      BOOST_REQUIRE_EQUAL( EVP_PKEY_sign( ctx.get(), nullptr, &len, msg.data(), msg.size() ), 1 );
      bytes sig( len );
      BOOST_REQUIRE_EQUAL( EVP_PKEY_sign( ctx.get(), sig.data(), &len, msg.data(), msg.size() ), 1 );
      sig.resize( len );
      return sig;
   }

} // anonymous namespace

BOOST_AUTO_TEST_SUITE( fc_pq )

// ---------------------------------------------------------------------------------------
// Scheme table
// ---------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE( scheme_table )
{
   BOOST_CHECK_EQUAL( supported_schemes().size(), 6u );
   BOOST_CHECK( !is_supported( 0 ) );
   BOOST_CHECK( !is_supported( 7 ) );
   BOOST_CHECK( !is_supported( 255 ) );
   BOOST_CHECK_THROW( get_scheme_info( scheme::unknown ), fc::exception );

   std::set<std::string> names;
   for( auto s : supported_schemes() )
   {
      const auto& info = get_scheme_info( s );
      BOOST_CHECK( is_supported( static_cast<uint8_t>( s ) ) );
      BOOST_CHECK( names.insert( info.name ).second );
      BOOST_CHECK( info.fam == ( info.name[0] == 'M' ? family::lattice : family::hash_based ) );

      // Sizes cross-checked against OpenSSL, an independent source.
      const auto key = private_key::from_seed( s, digest_of( "size check" ) );
      pkey_ptr ossl( EVP_PKEY_new_raw_public_key_ex( nullptr, info.name, nullptr,
                        reinterpret_cast<const unsigned char*>( key.get_public_key().data().data() ),
                        key.get_public_key().data().size() ), &EVP_PKEY_free );
      BOOST_REQUIRE_MESSAGE( ossl, "OpenSSL rejects public key for " << info.name );
      BOOST_CHECK_EQUAL( openssl_raw_public_key( ossl.get() ).size(), info.public_key_size );
      BOOST_CHECK_EQUAL( static_cast<uint32_t>( EVP_PKEY_get_size( ossl.get() ) ), info.signature_size );
   }
}

// ---------------------------------------------------------------------------------------
// NIST ACVP vectors
// ---------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE( acvp_ml_dsa )
{
   size_t keygen = 0, siggen = 0, sigver = 0;
   for( auto& r : load_vectors( "ml_dsa.txt" ) )
   {
      BOOST_TEST_CONTEXT( "ML-DSA tcId " << r["tcid"] << " " << r["type"] )
      {
         const scheme s = scheme_by_name( r["scheme"] );
         if( r["type"] == "keygen" )
         {
            const bytes seed = hex( r["seed"] );
            bytes pk, sk;
            detail::mldsa_keygen_internal( s, seed.data(), pk, sk );
            BOOST_CHECK( pk == hex( r["pk"] ) );
            BOOST_CHECK( sk == hex( r["sk"] ) );
            ++keygen;
         }
         else if( r["type"] == "siggen" )
         {
            const bytes sk = hex( r["sk"] ), msg = hex( r["msg"] ), ctx = hex( r["ctx"] );
            const bytes rnd = r.count( "rnd" ) ? hex( r["rnd"] ) : bytes();
            const bytes sig = detail::primary_sign( s, sk, msg, ctx, rnd.empty() ? nullptr : rnd.data() );
            BOOST_CHECK( sig == hex( r["sig"] ) );
            BOOST_CHECK( verify_both( s, hex( r["pk"] ), msg, ctx, sig ) );
            ++siggen;
         }
         else if( r["type"] == "sigver" )
         {
            const bool expected = r["result"] == "1";
            BOOST_CHECK_EQUAL( verify_both( s, hex( r["pk"] ), hex( r["msg"] ), hex( r["ctx"] ), hex( r["sig"] ) ),
                               expected );
            ++sigver;
         }
      }
   }
   BOOST_CHECK( keygen >= 6 && siggen >= 8 && sigver >= 8 );
}

BOOST_AUTO_TEST_CASE( acvp_slh_dsa )
{
   size_t keygen = 0, siggen = 0, sigver = 0;
   for( auto& r : load_vectors( "slh_dsa.txt" ) )
   {
      BOOST_TEST_CONTEXT( "SLH-DSA tcId " << r["tcid"] << " " << r["type"] )
      {
         const scheme s = scheme_by_name( r["scheme"] );
         if( r["type"] == "keygen" )
         {
            bytes pk, sk;
            detail::slhdsa_keygen_internal( s, hex( r["sk_seed"] ), hex( r["sk_prf"] ), hex( r["pk_seed"] ), pk, sk );
            BOOST_CHECK( pk == hex( r["pk"] ) );
            BOOST_CHECK( sk == hex( r["sk"] ) );
            ++keygen;
         }
         else if( r["type"] == "siggen" )
         {
            const bytes sk = hex( r["sk"] ), msg = hex( r["msg"] ), ctx = hex( r["ctx"] );
            const bytes rnd = r.count( "rnd" ) ? hex( r["rnd"] ) : bytes();
            const bytes sig = detail::primary_sign( s, sk, msg, ctx, rnd.empty() ? nullptr : rnd.data() );
            BOOST_CHECK( sig == hex( r["sig"] ) );
            BOOST_CHECK( verify_both( s, hex( r["pk"] ), msg, ctx, sig ) );
            ++siggen;
         }
         else if( r["type"] == "sigver" )
         {
            const bool expected = r["result"] == "1";
            BOOST_CHECK_EQUAL( verify_both( s, hex( r["pk"] ), hex( r["msg"] ), hex( r["ctx"] ), hex( r["sig"] ) ),
                               expected );
            ++sigver;
         }
      }
   }
   BOOST_CHECK( keygen >= 8 && siggen >= 8 && sigver >= 12 );
}

BOOST_AUTO_TEST_CASE( acvp_ml_kem )
{
   size_t count = 0;
   for( auto& r : load_vectors( "ml_kem.txt" ) )
   {
      BOOST_TEST_CONTEXT( "ML-KEM tcId " << r["tcid"] << " " << r["type"] )
      {
         const std::string& type = r["type"];
         if( type == "keygen" )
         {
            bytes seed = hex( r["d"] );
            const bytes z = hex( r["z"] );
            seed.insert( seed.end(), z.begin(), z.end() );
            bytes pk, sk;
            detail::mlkem_keygen_derand( seed.data(), pk, sk );
            BOOST_CHECK( pk == hex( r["ek"] ) );
            BOOST_CHECK( sk == hex( r["dk"] ) );
         }
         else if( type == "encaps" )
         {
            const bytes m = hex( r["m"] );
            bytes ct, ss;
            detail::mlkem_encaps_derand( hex( r["ek"] ), m.data(), ct, ss );
            BOOST_CHECK( ct == hex( r["c"] ) );
            BOOST_CHECK( ss == hex( r["k"] ) );
         }
         else if( type == "decaps" )
         {
            // Valid and modified ciphertexts: the expected key covers implicit rejection.
            bytes ss;
            detail::mlkem_decaps( hex( r["dk"] ), hex( r["c"] ), ss );
            BOOST_CHECK( ss == hex( r["k"] ) );
         }
         else if( type == "ekcheck" )
            BOOST_CHECK_EQUAL( detail::mlkem_check_public_key( hex( r["ek"] ) ), r["result"] == "1" );
         else if( type == "dkcheck" )
            BOOST_CHECK_EQUAL( detail::mlkem_check_secret_key( hex( r["dk"] ) ), r["result"] == "1" );
         else
            BOOST_FAIL( "unknown record type " << type );
         ++count;
      }
   }
   BOOST_CHECK( count >= 18 );
}

// ---------------------------------------------------------------------------------------
// Cross-checks with OpenSSL
// ---------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE( openssl_ml_dsa_keygen_matches )
{
   for( auto s : { scheme::ml_dsa_65, scheme::ml_dsa_87 } )
   {
      const auto& info = get_scheme_info( s );
      for( int i = 0; i < 3; ++i )
      {
         const seed_type seed = digest_of( "ml-dsa seed " + std::to_string( i ) );
         const auto key = private_key::from_seed( s, seed );
         const bytes raw_seed( reinterpret_cast<const unsigned char*>( seed.data() ),
                               reinterpret_cast<const unsigned char*>( seed.data() ) + 32 );
         auto ossl = openssl_key_from_seed( info.name, OSSL_PKEY_PARAM_ML_DSA_SEED, raw_seed );
         BOOST_CHECK( openssl_raw_public_key( ossl.get() ) == to_bytes( key.get_public_key().data() ) );

         // OpenSSL signs, fc verifies (both implementations).
         const fc::sha256 digest = digest_of( "openssl signs " + std::to_string( i ) );
         const bytes msg( reinterpret_cast<const unsigned char*>( digest.data() ),
                          reinterpret_cast<const unsigned char*>( digest.data() ) + 32 );
         const bytes sig = openssl_sign( ossl.get(), info.name, msg );
         BOOST_CHECK( key.get_public_key().verify( digest, signature( s, std::vector<char>( sig.begin(), sig.end() ) ) ) );
      }
   }
}

BOOST_AUTO_TEST_CASE( openssl_slh_dsa_sign_verify )
{
   for( auto s : { scheme::slh_dsa_sha2_128f } )   // a fast parameter set; the others are covered by ACVP
   {
      const auto& info = get_scheme_info( s );
      // SLH-DSA private key = SK.seed || SK.prf || PK.seed || PK.root; derive one via the vectors' keygen.
      bytes pk, sk;
      bytes n_bytes( info.public_key_size / 2, 0x42 );
      detail::slhdsa_keygen_internal( s, n_bytes, n_bytes, n_bytes, pk, sk );
      pkey_ptr ossl( EVP_PKEY_new_raw_private_key_ex( nullptr, info.name, nullptr, sk.data(), sk.size() ),
                     &EVP_PKEY_free );
      BOOST_REQUIRE( ossl );
      BOOST_CHECK( openssl_raw_public_key( ossl.get() ) == pk );
      const fc::sha256 digest = digest_of( "slh openssl" );
      const bytes msg( reinterpret_cast<const unsigned char*>( digest.data() ),
                       reinterpret_cast<const unsigned char*>( digest.data() ) + 32 );
      const bytes sig = openssl_sign( ossl.get(), info.name, msg );
      const public_key fc_pk( s, std::vector<char>( pk.begin(), pk.end() ) );
      BOOST_CHECK( fc_pk.verify( digest, signature( s, std::vector<char>( sig.begin(), sig.end() ) ) ) );
   }
}

BOOST_AUTO_TEST_CASE( openssl_ml_kem_interop )
{
   std::array<unsigned char, kem::keygen_seed_size> seed;
   for( size_t i = 0; i < seed.size(); ++i ) seed[i] = static_cast<unsigned char>( i );
   const auto fc_key = kem::private_key::from_seed( seed );

   // Same seed in OpenSSL gives the same encapsulation key.
   auto ossl = openssl_key_from_seed( "ML-KEM-1024", OSSL_PKEY_PARAM_ML_KEM_SEED, bytes( seed.begin(), seed.end() ) );
   BOOST_CHECK( openssl_raw_public_key( ossl.get() ) == to_bytes( fc_key.get_public_key() ) );

   // OpenSSL encapsulates, fc decapsulates.
   {
      pctx_ptr ctx( EVP_PKEY_CTX_new_from_pkey( nullptr, ossl.get(), nullptr ), &EVP_PKEY_CTX_free );
      BOOST_REQUIRE( ctx );
      BOOST_REQUIRE_EQUAL( EVP_PKEY_encapsulate_init( ctx.get(), nullptr ), 1 );
      size_t ct_len = 0, ss_len = 0;
      BOOST_REQUIRE_EQUAL( EVP_PKEY_encapsulate( ctx.get(), nullptr, &ct_len, nullptr, &ss_len ), 1 );
      bytes ct( ct_len ), ss( ss_len );
      BOOST_REQUIRE_EQUAL( EVP_PKEY_encapsulate( ctx.get(), ct.data(), &ct_len, ss.data(), &ss_len ), 1 );
      const fc::sha256 fc_ss = fc_key.decapsulate( std::vector<char>( ct.begin(), ct.end() ) );
      BOOST_CHECK( bytes( reinterpret_cast<const unsigned char*>( fc_ss.data() ),
                          reinterpret_cast<const unsigned char*>( fc_ss.data() ) + 32 ) == ss );
   }

   // fc encapsulates, OpenSSL decapsulates.
   {
      const auto enc = kem::encapsulate( fc_key.get_public_key() );
      pctx_ptr ctx( EVP_PKEY_CTX_new_from_pkey( nullptr, ossl.get(), nullptr ), &EVP_PKEY_CTX_free );
      BOOST_REQUIRE_EQUAL( EVP_PKEY_decapsulate_init( ctx.get(), nullptr ), 1 );
      size_t ss_len = 32;
      bytes ss( ss_len );
      const bytes ct = to_bytes( enc.ciphertext );
      BOOST_REQUIRE_EQUAL( EVP_PKEY_decapsulate( ctx.get(), ss.data(), &ss_len, ct.data(), ct.size() ), 1 );
      BOOST_CHECK( bytes( reinterpret_cast<const unsigned char*>( enc.shared_secret.data() ),
                          reinterpret_cast<const unsigned char*>( enc.shared_secret.data() ) + 32 ) == ss );
   }
}

// ---------------------------------------------------------------------------------------
// High-level API
// ---------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE( sign_verify_round_trip )
{
   for( auto s : supported_schemes() )
   {
      BOOST_TEST_CONTEXT( get_scheme_info( s ).name )
      {
         const auto key = private_key::generate( s );
         BOOST_REQUIRE( key.valid() );
         const auto digest = digest_of( "transaction" );
         const auto sig = key.sign( digest );
         BOOST_CHECK_EQUAL( sig.data().size(), get_scheme_info( s ).signature_size );
         BOOST_CHECK( key.get_public_key().verify( digest, sig ) );

         // Wrong message
         BOOST_CHECK( !key.get_public_key().verify( digest_of( "other transaction" ), sig ) );

         // Tampered signature (first, middle and last byte)
         for( size_t pos : { size_t( 0 ), sig.data().size() / 2, sig.data().size() - 1 } )
         {
            auto data = sig.data();
            data[pos] ^= 0x01;
            BOOST_CHECK( !key.get_public_key().verify( digest, signature( s, data ) ) );
         }

         // Other key
         const auto other = private_key::generate( s );
         BOOST_CHECK( !other.get_public_key().verify( digest, sig ) );

         // Empty objects never verify
         BOOST_CHECK( !public_key().verify( digest, sig ) );
         BOOST_CHECK( !key.get_public_key().verify( digest, signature() ) );
      }
   }
}

BOOST_AUTO_TEST_CASE( scheme_mismatch_rejected )
{
   const auto k65 = private_key::from_seed( scheme::ml_dsa_65, digest_of( "a" ) );
   const auto k87 = private_key::from_seed( scheme::ml_dsa_87, digest_of( "a" ) );
   const auto digest = digest_of( "msg" );
   BOOST_CHECK( !k87.get_public_key().verify( digest, k65.sign( digest ) ) );
}

BOOST_AUTO_TEST_CASE( hedged_signatures_differ )
{
   const auto key = private_key::from_seed( scheme::ml_dsa_65, digest_of( "hedged" ) );
   const auto digest = digest_of( "msg" );
   const auto a = key.sign( digest ), b = key.sign( digest );
   BOOST_CHECK( !( a == b ) );
   BOOST_CHECK( key.get_public_key().verify( digest, a ) );
   BOOST_CHECK( key.get_public_key().verify( digest, b ) );
}

BOOST_AUTO_TEST_CASE( deterministic_keys_and_derivation )
{
   const std::vector<char> master( 32, 'm' );
   const auto s1 = derive_seed( master, scheme::ml_dsa_65, "owner", 0 );
   BOOST_CHECK( s1 == derive_seed( master, scheme::ml_dsa_65, "owner", 0 ) );
   BOOST_CHECK( s1 != derive_seed( master, scheme::ml_dsa_65, "owner", 1 ) );
   BOOST_CHECK( s1 != derive_seed( master, scheme::ml_dsa_65, "active", 0 ) );
   BOOST_CHECK( s1 != derive_seed( master, scheme::ml_dsa_87, "owner", 0 ) );
   BOOST_CHECK( s1 != derive_seed( std::vector<char>( 32, 'n' ), scheme::ml_dsa_65, "owner", 0 ) );
   BOOST_CHECK_THROW( derive_seed( std::vector<char>( 31, 'm' ), scheme::ml_dsa_65, "owner", 0 ), fc::exception );

   for( auto s : supported_schemes() )
   {
      const auto a = private_key::from_seed( s, s1 );
      const auto b = private_key::from_seed( s, s1 );
      BOOST_CHECK( a.get_public_key() == b.get_public_key() );
      BOOST_CHECK( a.get_seed() == s1 );
   }
   BOOST_CHECK( private_key::from_seed( scheme::ml_dsa_65, s1 ).get_public_key()
                != private_key::from_seed( scheme::ml_dsa_65, digest_of( "x" ) ).get_public_key() );
}

BOOST_AUTO_TEST_CASE( private_key_copy_and_move )
{
   auto a = private_key::from_seed( scheme::ml_dsa_65, digest_of( "copy" ) );
   const auto pk = a.get_public_key();
   private_key b( a );
   BOOST_CHECK( b.get_public_key() == pk );
   private_key c( std::move( a ) );
   BOOST_CHECK( c.get_public_key() == pk );
   BOOST_CHECK( !a.valid() );
   b = std::move( c );
   BOOST_CHECK( !c.valid() );
   const auto digest = digest_of( "msg" );
   BOOST_CHECK( pk.verify( digest, b.sign( digest ) ) );
   BOOST_CHECK_THROW( private_key().sign( digest ), fc::exception );
}

BOOST_AUTO_TEST_CASE( commitments )
{
   std::set<std::vector<unsigned char>> seen;
   for( auto s : supported_schemes() )
   {
      const auto pk = private_key::from_seed( s, digest_of( "c" ) ).get_public_key();
      const auto c = pk.commitment();
      BOOST_CHECK_EQUAL( c.size(), 33u );
      BOOST_CHECK_EQUAL( c[0], commitment_prefix_base + static_cast<uint8_t>( s ) );
      BOOST_CHECK( c[0] != 0x02 && c[0] != 0x03 );   // never looks like a compressed secp256k1 key
      const auto h = sha3_256( pk.data().data(), pk.data().size() );
      BOOST_CHECK( std::equal( c.begin() + 1, c.end(), reinterpret_cast<const unsigned char*>( h.data() ) ) );
      BOOST_CHECK( seen.insert( std::vector<unsigned char>( c.begin(), c.end() ) ).second );
   }

   // SHA3-256("") known answer (FIPS 202)
   BOOST_CHECK_EQUAL( sha3_256( "", 0 ).str(), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a" );

   // The incremental encoder matches the one-shot hash ("abc", FIPS 202 known answer)
   {
      sha3_256_encoder enc;
      enc.put( 'a' );
      enc.write( "bc", 2 );
      const auto h = enc.result();
      BOOST_CHECK_EQUAL( h.str(), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532" );
      BOOST_CHECK( h == sha3_256( "abc", 3 ) );
      BOOST_CHECK_THROW( enc.write( "x", 1 ), fc::exception );
   }

   const auto pk = private_key::from_seed( scheme::slh_dsa_sha2_128s, digest_of( "r" ) ).get_public_key();
   const auto r1 = recovery_commitment( pk, std::vector<char>( 32, 's' ) );
   const auto r2 = recovery_commitment( pk, std::vector<char>( 32, 't' ) );
   BOOST_CHECK_EQUAL( r1.size(), 64u );
   BOOST_CHECK( !std::equal( r1.begin(), r1.end(), r2.begin() ) );
   std::vector<char> buf( pk.data() );
   buf.insert( buf.end(), 32, 's' );
   const auto h2 = fc::sha256::hash( buf.data(), buf.size() );
   BOOST_CHECK( std::equal( r1.begin(), r1.begin() + 32, reinterpret_cast<const unsigned char*>( h2.data() ) ) );
}

BOOST_AUTO_TEST_CASE( canary_keys )
{
   for( auto s : supported_schemes() )
   {
      const auto a = canary_public_key( s, "2026-12 genesis canary" );
      BOOST_CHECK( a == canary_public_key( s, "2026-12 genesis canary" ) );
      BOOST_CHECK( a != canary_public_key( s, "other" ) );
      BOOST_CHECK_EQUAL( a.data().size(), get_scheme_info( s ).public_key_size );
      // A signature by an unrelated key never verifies against the canary.
      const auto digest = digest_of( "canary" );
      if( s == scheme::ml_dsa_65 || s == scheme::slh_dsa_sha2_128f )
         BOOST_CHECK( !a.verify( digest, private_key::from_seed( s, digest_of( "k" ) ).sign( digest ) ) );
   }
}

BOOST_AUTO_TEST_CASE( malformed_input )
{
   for( auto s : supported_schemes() )
   {
      const auto& info = get_scheme_info( s );
      BOOST_CHECK_THROW( public_key( s, std::vector<char>( info.public_key_size - 1 ) ), fc::exception );
      BOOST_CHECK_THROW( public_key( s, std::vector<char>( info.public_key_size + 1 ) ), fc::exception );
      BOOST_CHECK_THROW( signature( s, std::vector<char>( info.signature_size - 1 ) ), fc::exception );
      BOOST_CHECK_THROW( signature( s, std::vector<char>() ), fc::exception );

      // All-zero key and signature of the right size must be rejected, not crash.
      const public_key zero_pk( s, std::vector<char>( info.public_key_size, 0 ) );
      const signature zero_sig( s, std::vector<char>( info.signature_size, 0 ) );
      BOOST_CHECK( !zero_pk.verify( digest_of( "x" ), zero_sig ) );
      const signature ff_sig( s, std::vector<char>( info.signature_size, '\xff' ) );
      BOOST_CHECK( !zero_pk.verify( digest_of( "x" ), ff_sig ) );

      // Wrong sizes at the low level
      const bytes pk( info.public_key_size ), sig( info.signature_size + 1 ), msg( 32 );
      BOOST_CHECK( !detail::primary_verify( s, pk.data(), pk.size(), msg.data(), 32, nullptr, 0, sig.data(), sig.size() ) );
      BOOST_CHECK( !detail::openssl_verify( s, pk.data(), pk.size(), msg.data(), 32, nullptr, 0, sig.data(), sig.size() ) );
   }
   BOOST_CHECK_THROW( public_key( scheme::unknown, std::vector<char>( 32 ) ), fc::exception );
   BOOST_CHECK_THROW( public_key( static_cast<scheme>( 99 ), std::vector<char>( 32 ) ), fc::exception );
   BOOST_CHECK( !detail::primary_verify( static_cast<scheme>( 99 ), nullptr, 0, nullptr, 0, nullptr, 0, nullptr, 0 ) );
}

BOOST_AUTO_TEST_CASE( raw_serialization )
{
   for( auto s : { scheme::ml_dsa_65, scheme::slh_dsa_sha2_128s } )
   {
      const auto key = private_key::from_seed( s, digest_of( "ser" ) );
      const auto digest = digest_of( "msg" );
      const auto sig = key.sign( digest );

      const auto pk_bytes = fc::raw::pack( key.get_public_key() );
      const auto sig_bytes = fc::raw::pack( sig );
      BOOST_CHECK_EQUAL( static_cast<uint8_t>( pk_bytes[0] ), static_cast<uint8_t>( s ) );

      const auto pk2 = fc::raw::unpack<public_key>( pk_bytes );
      const auto sig2 = fc::raw::unpack<signature>( sig_bytes );
      BOOST_CHECK( pk2 == key.get_public_key() );
      BOOST_CHECK( sig2 == sig );
      BOOST_CHECK( pk2.verify( digest, sig2 ) );

      // Unknown scheme id
      auto bad = pk_bytes;
      bad[0] = 0x63;
      BOOST_CHECK_THROW( fc::raw::unpack<public_key>( bad ), fc::exception );
      bad[0] = 0;
      BOOST_CHECK_THROW( fc::raw::unpack<public_key>( bad ), fc::exception );

      // Length that does not match the scheme: rejected before allocation
      std::vector<char> huge;
      huge.push_back( static_cast<char>( s ) );
      for( char c : fc::raw::pack( fc::unsigned_int( 0x7fffffff ) ) ) huge.push_back( c );
      BOOST_CHECK_THROW( fc::raw::unpack<public_key>( huge ), fc::exception );
      BOOST_CHECK_THROW( fc::raw::unpack<signature>( huge ), fc::exception );

      // Truncated input
      BOOST_CHECK_THROW( fc::raw::unpack<signature>( std::vector<char>( sig_bytes.begin(), sig_bytes.end() - 1 ) ),
                         fc::exception );

      // Overlong (non-canonical) length varint is rejected: same value, other encoding
      {
         std::vector<char> overlong;
         overlong.push_back( pk_bytes[0] );
         const uint32_t len = get_scheme_info( s ).public_key_size;
         std::vector<char> canonical = fc::raw::pack( fc::unsigned_int( len ) );
         canonical.back() |= '\x80';
         canonical.push_back( '\x00' );
         overlong.insert( overlong.end(), canonical.begin(), canonical.end() );
         overlong.insert( overlong.end(), key.get_public_key().data().begin(), key.get_public_key().data().end() );
         BOOST_CHECK_THROW( fc::raw::unpack<public_key>( overlong ), fc::exception );
      }

      // A public key encoding is not a valid signature encoding
      BOOST_CHECK_THROW( fc::raw::unpack<signature>( pk_bytes ), fc::exception );

      // Empty objects are not serializable
      BOOST_CHECK_THROW( fc::raw::pack( public_key() ), fc::exception );
   }
}

BOOST_AUTO_TEST_CASE( variant_serialization )
{
   const auto key = private_key::from_seed( scheme::ml_dsa_65, digest_of( "var" ) );
   const auto sig = key.sign( digest_of( "msg" ) );
   fc::variant v;
   fc::to_variant( key.get_public_key(), v, 2 );
   BOOST_CHECK_EQUAL( v.as_string().substr( 0, 10 ), "ML-DSA-65:" );
   public_key pk;
   fc::from_variant( v, pk, 2 );
   BOOST_CHECK( pk == key.get_public_key() );

   fc::to_variant( sig, v, 2 );
   signature sig2;
   fc::from_variant( v, sig2, 2 );
   BOOST_CHECK( sig2 == sig );

   BOOST_CHECK_THROW( fc::from_variant( fc::variant( "ML-DSA-65:00" ), pk, 2 ), fc::exception );
   BOOST_CHECK_THROW( fc::from_variant( fc::variant( "RSA:00" ), pk, 2 ), fc::exception );
   BOOST_CHECK_THROW( fc::from_variant( fc::variant( "no separator" ), pk, 2 ), fc::exception );
}

BOOST_AUTO_TEST_CASE( kem_round_trip )
{
   const auto key = kem::private_key::generate();
   BOOST_REQUIRE( key.valid() );
   BOOST_CHECK_EQUAL( key.get_public_key().size(), kem::public_key_size );
   const auto enc = kem::encapsulate( key.get_public_key() );
   BOOST_CHECK_EQUAL( enc.ciphertext.size(), kem::ciphertext_size );
   BOOST_CHECK( key.decapsulate( enc.ciphertext ) == enc.shared_secret );

   // Implicit rejection: a modified ciphertext gives a different (pseudorandom) secret.
   auto ct = enc.ciphertext;
   ct[0] ^= 1;
   BOOST_CHECK( key.decapsulate( ct ) != enc.shared_secret );

   // Two encapsulations to the same key differ.
   BOOST_CHECK( kem::encapsulate( key.get_public_key() ).shared_secret != enc.shared_secret );

   // Malformed input
   BOOST_CHECK_THROW( kem::encapsulate( std::vector<char>( kem::public_key_size - 1 ) ), fc::exception );
   BOOST_CHECK_THROW( kem::encapsulate( std::vector<char>( kem::public_key_size, '\xff' ) ), fc::exception );
   BOOST_CHECK_THROW( key.decapsulate( std::vector<char>( kem::ciphertext_size + 1 ) ), fc::exception );
   BOOST_CHECK_THROW( kem::private_key().decapsulate( enc.ciphertext ), fc::exception );
}


// ---------------------------------------------------------------------------------------
// ECDSA canary
// ---------------------------------------------------------------------------------------
namespace {
   /// Independent check with OpenSSL BIGNUM: is x the x-coordinate of a secp256k1 point?
   bool on_secp256k1( const unsigned char* x32 )
   {
      std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> ctx( BN_CTX_new(), &BN_CTX_free );
      BIGNUM* p = nullptr;
      BOOST_REQUIRE( BN_hex2bn( &p, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F" ) );
      std::unique_ptr<BIGNUM, decltype(&BN_free)> pp( p, &BN_free ), x( BN_bin2bn( x32, 32, nullptr ), &BN_free ),
         rhs( BN_new(), &BN_free ), seven( BN_new(), &BN_free ), y( BN_new(), &BN_free );
      if( BN_cmp( x.get(), p ) >= 0 )
         return false;
      BN_set_word( seven.get(), 7 );
      BN_mod_sqr( rhs.get(), x.get(), p, ctx.get() );
      BN_mod_mul( rhs.get(), rhs.get(), x.get(), p, ctx.get() );
      BN_mod_add( rhs.get(), rhs.get(), seven.get(), p, ctx.get() );
      // p = 3 mod 4: y = rhs^((p+1)/4); a square root exists iff y^2 == rhs.
      std::unique_ptr<BIGNUM, decltype(&BN_free)> e( BN_dup( p ), &BN_free ), y2( BN_new(), &BN_free );
      BN_add_word( e.get(), 1 );
      BN_rshift( e.get(), e.get(), 2 );
      BN_mod_exp( y.get(), rhs.get(), e.get(), p, ctx.get() );
      BN_mod_sqr( y2.get(), y.get(), p, ctx.get() );
      return BN_cmp( y2.get(), rhs.get() ) == 0;
   }
}

BOOST_AUTO_TEST_CASE( ecdsa_canary )
{
   for( const std::string seed : { "BitShares PQ canary 2026", "other seed", "" } )
   {
      const auto key = ecdsa_canary_public_key( seed );
      BOOST_CHECK( key.valid() );
      BOOST_CHECK( key == ecdsa_canary_public_key( seed ) );
      const auto data = key.serialize();
      BOOST_CHECK_EQUAL( data[0], 0x02 );
      // x must be the hash for the first counter that gives a curve point.
      bool found = false;
      for( uint32_t counter = 0; counter < 1024 && !found; ++counter )
      {
         const auto x = fc::sha256::hash( "BTS-PQ-CANARY/secp256k1/" + seed + "/" + std::to_string( counter ) );
         const auto* xb = reinterpret_cast<const unsigned char*>( x.data() );
         if( on_secp256k1( xb ) )
         {
            BOOST_CHECK( std::equal( data.begin() + 1, data.end(), xb ) );
            found = true;
         }
      }
      BOOST_CHECK( found );
   }
   BOOST_CHECK( ecdsa_canary_public_key( "a" ) != ecdsa_canary_public_key( "b" ) );
   // The canary key round-trips through the standard ECDSA key encoding.
   const auto k = ecdsa_canary_public_key( "BitShares PQ canary 2026" );
   BOOST_CHECK( fc::ecc::public_key::from_base58( k.to_base58() ) == k );
}

// ---------------------------------------------------------------------------------------
// Hybrid KEM
// ---------------------------------------------------------------------------------------
namespace {
   hybrid::private_key fixed_hybrid_key( bool with_ecdh )
   {
      std::array<unsigned char, kem::keygen_seed_size> seed;
      for( size_t i = 0; i < seed.size(); ++i ) seed[i] = static_cast<unsigned char>( 0xA0 + i );
      fc::optional<fc::ecc::private_key> ecdh;
      if( with_ecdh )
         ecdh = fc::ecc::private_key::regenerate( digest_of( "hybrid recipient ecdh" ) );
      return hybrid::private_key::from_parts( ecdh, kem::private_key::from_seed( seed ) );
   }

   std::vector<char> str_bytes( const std::string& s ) { return std::vector<char>( s.begin(), s.end() ); }
}

BOOST_AUTO_TEST_CASE( hybrid_components )
{
   BOOST_CHECK( hybrid::is_supported( hybrid::component::ecdh_secp256k1 ) );
   BOOST_CHECK( hybrid::is_supported( hybrid::component::ml_kem_1024 ) );
   BOOST_CHECK( !hybrid::is_supported( hybrid::component::hqc_128 ) );   // reserved until standardised
   BOOST_CHECK( !hybrid::is_supported( static_cast<hybrid::component>( 0 ) ) );
   BOOST_CHECK_EQUAL( hybrid::ciphertext_size( hybrid::component::ecdh_secp256k1 ), 33u );
   BOOST_CHECK_EQUAL( hybrid::ciphertext_size( hybrid::component::ml_kem_1024 ), 1568u );
   BOOST_CHECK_THROW( hybrid::ciphertext_size( hybrid::component::hqc_128 ), fc::exception );
}

BOOST_AUTO_TEST_CASE( hybrid_round_trip )
{
   for( bool with_ecdh : { true, false } )
   {
      BOOST_TEST_CONTEXT( "with_ecdh=" << with_ecdh )
      {
         const auto key = hybrid::private_key::generate( with_ecdh );
         const auto pk = key.get_public_key();
         BOOST_CHECK_EQUAL( pk.components().size(), with_ecdh ? 2u : 1u );

         const auto enc = hybrid::encapsulate( pk );
         BOOST_CHECK( hybrid::decapsulate( key, enc.ciphertexts ) == enc.key );
         BOOST_CHECK( !( hybrid::encapsulate( pk ).key == enc.key ) );

         const auto plaintext = str_bytes( "transfer memo: invoice 42" );
         const auto aad = str_bytes( "from:alice to:bob v2" );
         const auto sealed = hybrid::seal( pk, plaintext, aad );
         BOOST_CHECK( sealed.ciphertext != plaintext );
         BOOST_CHECK( hybrid::open( key, sealed, aad ) == plaintext );

         // Empty plaintext and empty AAD
         const auto empty = hybrid::seal( pk, {}, {} );
         BOOST_CHECK( hybrid::open( key, empty, {} ).empty() );

         // Wrong AAD, modified ciphertext, tag or KEM ciphertext: rejected
         BOOST_CHECK_THROW( hybrid::open( key, sealed, str_bytes( "from:mallory to:bob v2" ) ), fc::exception );
         auto bad = sealed; bad.ciphertext[0] ^= 1;
         BOOST_CHECK_THROW( hybrid::open( key, bad, aad ), fc::exception );
         bad = sealed; bad.tag[15] ^= 1;
         BOOST_CHECK_THROW( hybrid::open( key, bad, aad ), fc::exception );
         bad = sealed; bad.kem_ciphertexts.back().data[100] ^= 1;   // ML-KEM implicit rejection -> wrong K
         BOOST_CHECK_THROW( hybrid::open( key, bad, aad ), fc::exception );

         // Wrong recipient
         BOOST_CHECK_THROW( hybrid::open( hybrid::private_key::generate( with_ecdh ), sealed, aad ), fc::exception );

         // Serialization round trip
         const auto packed = fc::raw::pack( sealed );
         const auto unpacked = fc::raw::unpack<hybrid::sealed_message>( packed );
         BOOST_CHECK( hybrid::open( key, unpacked, aad ) == plaintext );
      }
   }
}

BOOST_AUTO_TEST_CASE( hybrid_rejects_downgrade_and_malformed )
{
   const auto key = fixed_hybrid_key( true );
   const auto pk = key.get_public_key();
   const auto enc = hybrid::encapsulate( pk );
   BOOST_REQUIRE_EQUAL( enc.ciphertexts.size(), 2u );

   // Stripping the ECDH component (or the ML-KEM component) is refused.
   BOOST_CHECK_THROW( hybrid::decapsulate( key, { enc.ciphertexts[1] } ), fc::exception );
   BOOST_CHECK_THROW( hybrid::decapsulate( key, { enc.ciphertexts[0] } ), fc::exception );
   // Wrong order, duplicates, or an extra component
   BOOST_CHECK_THROW( hybrid::decapsulate( key, { enc.ciphertexts[1], enc.ciphertexts[0] } ), fc::exception );
   BOOST_CHECK_THROW( hybrid::decapsulate( key, { enc.ciphertexts[1], enc.ciphertexts[1] } ), fc::exception );
   BOOST_CHECK_THROW( hybrid::decapsulate( key, { enc.ciphertexts[0], enc.ciphertexts[1], enc.ciphertexts[1] } ),
                      fc::exception );
   // A message with ECDH sent to a key without ECDH
   BOOST_CHECK_THROW( hybrid::decapsulate( fixed_hybrid_key( false ), enc.ciphertexts ), fc::exception );

   // Invalid ephemeral point (x with no curve point; prefix 0x05)
   auto bad = enc.ciphertexts;
   std::fill( bad[0].data.begin() + 1, bad[0].data.end(), '\xff' );
   BOOST_CHECK_THROW( hybrid::decapsulate( key, bad ), fc::exception );
   bad = enc.ciphertexts;
   bad[0].data[0] = 0x05;
   BOOST_CHECK_THROW( hybrid::decapsulate( key, bad ), fc::exception );
   // Wrong sizes
   bad = enc.ciphertexts;
   bad[1].data.pop_back();
   BOOST_CHECK_THROW( hybrid::decapsulate( key, bad ), fc::exception );

   // A public key without ML-KEM is refused.
   hybrid::public_key classical_only;
   classical_only.ecdh = pk.ecdh;
   BOOST_CHECK_THROW( hybrid::encapsulate( classical_only ), fc::exception );
   BOOST_CHECK_THROW( classical_only.commitment(), fc::exception );
   hybrid::public_key invalid_mlkem = pk;
   std::fill( invalid_mlkem.mlkem.begin(), invalid_mlkem.mlkem.end(), '\xff' );
   BOOST_CHECK_THROW( hybrid::encapsulate( invalid_mlkem ), fc::exception );

   // Serialization: unknown or reserved component, bad counts
   const auto packed = fc::raw::pack( hybrid::seal( pk, str_bytes( "x" ), {} ) );
   auto p = packed;
   BOOST_REQUIRE_EQUAL( p[0], 2 );          // two components
   p[1] = static_cast<char>( hybrid::component::hqc_128 );
   BOOST_CHECK_THROW( fc::raw::unpack<hybrid::sealed_message>( p ), fc::exception );
   p = packed; p[1] = 0x7f;
   BOOST_CHECK_THROW( fc::raw::unpack<hybrid::sealed_message>( p ), fc::exception );
   p = packed; p[0] = 0;
   BOOST_CHECK_THROW( fc::raw::unpack<hybrid::sealed_message>( p ), fc::exception );
   p = packed; p[0] = 4;
   BOOST_CHECK_THROW( fc::raw::unpack<hybrid::sealed_message>( p ), fc::exception );
   // Duplicate component (found by fuzz_pq_unpack): ECDH twice
   {
      hybrid::sealed_message dup = fc::raw::unpack<hybrid::sealed_message>( packed );
      dup.kem_ciphertexts[1] = dup.kem_ciphertexts[0];
      BOOST_CHECK_THROW( fc::raw::unpack<hybrid::sealed_message>( fc::raw::pack( dup ) ), fc::exception );
   }
   // Overlong varint for the component count: 0x82 0x00 instead of 0x02
   p = packed;
   p[0] = '\x82';
   p.insert( p.begin() + 1, '\x00' );
   BOOST_CHECK_THROW( fc::raw::unpack<hybrid::sealed_message>( p ), fc::exception );
   BOOST_CHECK_THROW( fc::raw::unpack<hybrid::sealed_message>( std::vector<char>( packed.begin(), packed.end() - 1 ) ),
                      fc::exception );
}

BOOST_AUTO_TEST_CASE( hybrid_combiner_independent_check )
{
   // Recompute K from the plan's formula with independent code: the recipient's ECDH via
   // fc::ecc, ML-KEM decapsulation via OpenSSL, HKDF-SHA-512 via OpenSSL directly.
   const auto key = fixed_hybrid_key( true );
   const auto pk = key.get_public_key();
   std::array<unsigned char, 32> m;
   for( size_t i = 0; i < m.size(); ++i ) m[i] = static_cast<unsigned char>( i * 7 );
   const auto enc = detail::hybrid_encapsulate_derand( pk, digest_of( "ephemeral" ), m );

   // ECDH: shared secret = SHA-512(x of r * E)
   fc::ecc::public_key_data eph;
   std::copy( enc.ciphertexts[0].data.begin(), enc.ciphertexts[0].data.end(), eph.begin() );
   const auto ss_ecdh = key.ecdh()->get_shared_secret( fc::ecc::public_key( eph ) );

   // ML-KEM via OpenSSL, same key seed
   std::array<unsigned char, kem::keygen_seed_size> seed;
   for( size_t i = 0; i < seed.size(); ++i ) seed[i] = static_cast<unsigned char>( 0xA0 + i );
   auto ossl = openssl_key_from_seed( "ML-KEM-1024", OSSL_PKEY_PARAM_ML_KEM_SEED, bytes( seed.begin(), seed.end() ) );
   pctx_ptr dctx( EVP_PKEY_CTX_new_from_pkey( nullptr, ossl.get(), nullptr ), &EVP_PKEY_CTX_free );
   BOOST_REQUIRE_EQUAL( EVP_PKEY_decapsulate_init( dctx.get(), nullptr ), 1 );
   bytes ss_mlkem( 32 );
   size_t ss_len = 32;
   const bytes ct = to_bytes( enc.ciphertexts[1].data );
   BOOST_REQUIRE_EQUAL( EVP_PKEY_decapsulate( dctx.get(), ss_mlkem.data(), &ss_len, ct.data(), ct.size() ), 1 );

   // Recipient commitment = SHA3-256("BTS-KEM-v2/PK" || 0x01 || ecdh pk || 0x02 || mlkem pk)
   std::vector<char> pkbuf = str_bytes( "BTS-KEM-v2/PK" );
   pkbuf.push_back( 1 );
   const auto ecdh_pub = pk.ecdh->serialize();
   pkbuf.insert( pkbuf.end(), ecdh_pub.begin(), ecdh_pub.end() );
   pkbuf.push_back( 2 );
   pkbuf.insert( pkbuf.end(), pk.mlkem.begin(), pk.mlkem.end() );
   bytes commitment( 32 );
   unsigned int clen = 32;
   BOOST_REQUIRE_EQUAL( EVP_Digest( pkbuf.data(), pkbuf.size(), commitment.data(), &clen, EVP_sha3_256(), nullptr ), 1 );
   BOOST_CHECK( std::equal( commitment.begin(), commitment.end(),
                            reinterpret_cast<const unsigned char*>( pk.commitment().data() ) ) );

   bytes ikm( reinterpret_cast<const unsigned char*>( ss_ecdh.data() ),
              reinterpret_cast<const unsigned char*>( ss_ecdh.data() ) + 64 );
   ikm.insert( ikm.end(), ss_mlkem.begin(), ss_mlkem.end() );
   bytes info = { 'B', 'T', 'S', '-', 'K', 'E', 'M', '-', 'v', '2' };
   for( const auto& c : enc.ciphertexts )
   {
      info.push_back( static_cast<unsigned char>( c.id ) );
      info.insert( info.end(), c.data.begin(), c.data.end() );
   }
   info.insert( info.end(), commitment.begin(), commitment.end() );

   std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)> kdf( EVP_KDF_fetch( nullptr, "HKDF", nullptr ), &EVP_KDF_free );
   std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> kctx( EVP_KDF_CTX_new( kdf.get() ), &EVP_KDF_CTX_free );
   char md[] = "SHA512";
   OSSL_PARAM params[] = {
      OSSL_PARAM_construct_utf8_string( OSSL_KDF_PARAM_DIGEST, md, 0 ),
      OSSL_PARAM_construct_octet_string( OSSL_KDF_PARAM_KEY, ikm.data(), ikm.size() ),
      OSSL_PARAM_construct_octet_string( OSSL_KDF_PARAM_INFO, info.data(), info.size() ),
      OSSL_PARAM_construct_end()
   };
   bytes expected( 64 );
   BOOST_REQUIRE_EQUAL( EVP_KDF_derive( kctx.get(), expected.data(), expected.size(), params ), 1 );
   BOOST_CHECK( std::equal( expected.begin(), expected.end(), enc.key.begin() ) );

   // And the recipient derives the same K.
   BOOST_CHECK( hybrid::decapsulate( key, enc.ciphertexts ) == enc.key );

   // Pinned known answer: guards the format against accidental changes.
   BOOST_CHECK_EQUAL( fc::to_hex( reinterpret_cast<const char*>( enc.key.data() ), 64 ),
                      "9fdb787d765485af57d3cf1e109cf2a810bed37ccc877da4f8355f7978cd8e3d"
                      "6ad0ea8b000f5224dd460f99e813b684c26f997a757fb67b976a96ef4855b253" );
}

BOOST_AUTO_TEST_CASE( no_verifier_disagreement_in_normal_build )
{
#ifndef FC_PQ_FAULT_INJECTION
   // All signatures above were checked by both verifiers; none may have disagreed.
   BOOST_CHECK_EQUAL( verifier_disagreement_count(), 0u );
#endif
}

BOOST_AUTO_TEST_CASE( hybrid_key_derivation_and_serialization )
{
   const std::vector<char> master( 64, 'M' );
   const auto a = hybrid::private_key::derive( master, "memo", 0 );
   const auto b = hybrid::private_key::derive( master, "memo", 0 );
   BOOST_CHECK( fc::raw::pack( a.get_public_key() ) == fc::raw::pack( b.get_public_key() ) );
   BOOST_CHECK( fc::raw::pack( a.get_public_key() ) != fc::raw::pack( hybrid::private_key::derive( master, "memo", 1 ).get_public_key() ) );
   BOOST_CHECK( fc::raw::pack( a.get_public_key() ) != fc::raw::pack( hybrid::private_key::derive( master, "node", 0 ).get_public_key() ) );
   BOOST_CHECK_THROW( hybrid::private_key::derive( std::vector<char>( 16, 'x' ), "memo", 0 ), fc::exception );

   for( bool with_ecdh : { true, false } )
   {
      const auto pk = hybrid::private_key::derive( master, "memo", 0, with_ecdh ).get_public_key();
      const auto packed = fc::raw::pack( pk );
      BOOST_CHECK_EQUAL( packed.size(), with_ecdh ? 1u + 34u + 1569u : 1u + 1569u );
      const auto pk2 = fc::raw::unpack<hybrid::public_key>( packed );
      BOOST_CHECK( pk2.commitment() == pk.commitment() );
      // A message sealed to the unpacked key opens with the derived private key.
      const auto sealed = hybrid::seal( pk2, str_bytes( "hello" ), {} );
      BOOST_CHECK( hybrid::open( hybrid::private_key::derive( master, "memo", 0, with_ecdh ), sealed, {} ) == str_bytes( "hello" ) );
      auto bad = packed; bad[0] = 3;
      BOOST_CHECK_THROW( fc::raw::unpack<hybrid::public_key>( bad ), fc::exception );
      bad = packed; bad[1] = 9;
      BOOST_CHECK_THROW( fc::raw::unpack<hybrid::public_key>( bad ), fc::exception );
   }
}

// ---------------------------------------------------------------------------------------
// Constant-time ECDH, Argon2id light profile
// ---------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE( ecdh_constant_time_matches_legacy )
{
   for( int i = 0; i < 500; ++i )
   {
      const auto a = fc::ecc::private_key::generate();
      const auto b = fc::ecc::private_key::generate();
      const auto ss = ecdh_shared_secret( a, b.get_public_key() );
      // Same value as the former variable-time implementation, so memos and P2P sessions
      // stay compatible with older nodes and wallets.
      BOOST_CHECK( ss == detail::ecdh_shared_secret_vartime_reference( a, b.get_public_key() ) );
      BOOST_CHECK( ss == a.get_shared_secret( b.get_public_key() ) );
      BOOST_CHECK( ss == ecdh_shared_secret( b, a.get_public_key() ) );
   }
   // Fixed known answer (computed with the former implementation): keys from fixed seeds.
   {
      const auto a = fc::ecc::private_key::regenerate( fc::sha256::hash( std::string( "ecdh-kat-a" ) ) );
      const auto b = fc::ecc::private_key::regenerate( fc::sha256::hash( std::string( "ecdh-kat-b" ) ) );
      BOOST_CHECK_EQUAL( a.get_shared_secret( b.get_public_key() ).str(),
                         "8eaa588a92cc19ce734fbe9773382dc3b8baae15be9f8de5ad8e0021de5cf0bd"
                         "0f6358830acc8b7f51d20bcaa16d9b1428b69514ead943b3cbc6d5de8905f7ec" );
   }
   fc::ecc::public_key_data bad;
   bad[0] = 0x02;
   std::fill( bad.begin() + 1, bad.end(), 0xff );   // x >= p: not a point
   BOOST_CHECK_THROW( ecdh_shared_secret( fc::ecc::private_key::generate(), fc::ecc::public_key( bad ) ), fc::exception );
   BOOST_CHECK_THROW( ecdh_shared_secret( fc::ecc::private_key::generate(), fc::ecc::public_key() ), fc::exception );
}

BOOST_AUTO_TEST_CASE( hkdf_sha512_public_helper )
{
   // RFC 5869 does not define SHA-512 vectors; check against OpenSSL's HKDF with an explicit
   // empty salt computed independently through EVP_PKEY_derive.
   const std::vector<unsigned char> ikm( 40, 0x0b );
   const std::string info = "BTS-test-info";
   const auto a = hkdf_sha512( ikm, info, 48 );
   BOOST_CHECK_EQUAL( a.size(), 48u );
   BOOST_CHECK( a == hkdf_sha512( ikm, info, 48 ) );
   BOOST_CHECK( a != hkdf_sha512( ikm, info + "x", 48 ) );
   std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> pctx( EVP_PKEY_CTX_new_id( EVP_PKEY_HKDF, nullptr ),
                                                                     &EVP_PKEY_CTX_free );
   BOOST_REQUIRE( pctx && EVP_PKEY_derive_init( pctx.get() ) == 1 );
   BOOST_REQUIRE( EVP_PKEY_CTX_set_hkdf_md( pctx.get(), EVP_sha512() ) == 1 );
   BOOST_REQUIRE( EVP_PKEY_CTX_set1_hkdf_key( pctx.get(), ikm.data(), static_cast<int>( ikm.size() ) ) == 1 );
   BOOST_REQUIRE( EVP_PKEY_CTX_add1_hkdf_info( pctx.get(), reinterpret_cast<const unsigned char*>( info.data() ),
                                               static_cast<int>( info.size() ) ) == 1 );
   std::vector<unsigned char> b( 48 );
   size_t len = b.size();
   BOOST_REQUIRE( EVP_PKEY_derive( pctx.get(), b.data(), &len ) == 1 && len == 48 );
   BOOST_CHECK( a == b );
   BOOST_CHECK_THROW( hkdf_sha512( ikm, info, 0 ), fc::exception );
}

BOOST_AUTO_TEST_CASE( argon2id_rfc9106_vector )
{
   // RFC 9106, section 5.3 (Argon2id test vector)
   const auto tag = detail::argon2id( bytes( 32, 0x01 ), bytes( 16, 0x02 ), bytes( 8, 0x03 ), bytes( 12, 0x04 ),
                                      3, 32, 4, 32 );
   BOOST_CHECK_EQUAL( fc::to_hex( reinterpret_cast<const char*>( tag.data() ), tag.size() ),
                      "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659" );
   BOOST_CHECK_THROW( detail::argon2id( bytes( 8, 1 ), bytes( 7, 2 ), {}, {}, 3, 32, 1, 32 ), fc::exception );
}

BOOST_AUTO_TEST_CASE( light_profile_password_rules )
{
   BOOST_CHECK_LT( estimate_password_entropy_bits( "" ), 1.0 );
   BOOST_CHECK_LT( estimate_password_entropy_bits( "password123" ), light_profile_min_password_bits );
   BOOST_CHECK_LT( estimate_password_entropy_bits( std::string( 64, 'a' ) ), light_profile_min_password_bits );
   BOOST_CHECK_LT( estimate_password_entropy_bits( "abababababababababababababababab" ), light_profile_min_password_bits );
   BOOST_CHECK_GE( estimate_password_entropy_bits( "correct horse battery staple violin 7 meadow" ),
                   light_profile_min_password_bits );

   const std::string strong = "Tq7#vL2!pX9@mW4$kR8&zN3^";
   argon2id_params min_params;
   min_params.memory_kib = argon2id_min_memory_kib;
   min_params.iterations = argon2id_min_iterations;
   min_params.lanes = 4;

   BOOST_CHECK_THROW( light_profile_master_seed( "password123", "alice", min_params ), fc::exception );
   argon2id_params weak = min_params;
   weak.memory_kib = 64 * 1024;
   BOOST_CHECK_THROW( light_profile_master_seed( strong, "alice", weak ), fc::exception );
   weak = min_params;
   weak.iterations = 1;
   BOOST_CHECK_THROW( light_profile_master_seed( strong, "alice", weak ), fc::exception );
   BOOST_CHECK_THROW( light_profile_master_seed( strong, "", min_params ), fc::exception );

   const auto seed = light_profile_master_seed( strong, "alice", min_params );
   BOOST_CHECK_EQUAL( seed.size(), 64u );
   BOOST_CHECK( seed == light_profile_master_seed( strong, "alice", min_params ) );
   BOOST_CHECK( seed != light_profile_master_seed( strong, "bob", min_params ) );   // account name is the salt
   // Usable with the normal derivation
   const auto k = private_key::from_seed( scheme::ml_dsa_65, derive_seed( seed, scheme::ml_dsa_65, "active", 0 ) );
   BOOST_CHECK( k.valid() );
}

// ---------------------------------------------------------------------------------------
// Cross-architecture determinism
// ---------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE( cross_architecture_determinism_digest )
{
   // Hash of every deterministic output: key generation, deterministic signatures, ML-KEM,
   // hybrid KEM, commitments, canaries and derivation. CI runs this on x86-64 and ARM64; any
   // difference between architectures (or compilers) changes the digest.
   std::vector<char> all;
   auto add = [&all]( const void* p, size_t n ) {
      all.insert( all.end(), static_cast<const char*>( p ), static_cast<const char*>( p ) + n );
   };
   const bytes msg( 32, 0x5a );
   for( auto s : supported_schemes() )
   {
      const auto key = private_key::from_seed( s, digest_of( "determinism" ) );
      add( key.get_public_key().data().data(), key.get_public_key().data().size() );
      const auto c = key.get_public_key().commitment();
      add( c.data(), c.size() );
      if( s == scheme::ml_dsa_65 || s == scheme::ml_dsa_87 )
      {
         bytes pk, sk;
         const bytes xi( 32, 0x33 );
         detail::mldsa_keygen_internal( s, xi.data(), pk, sk );
         const auto sig = detail::primary_sign( s, sk, msg, {}, nullptr );   // deterministic variant
         add( sig.data(), sig.size() );
      }
      else if( s == scheme::slh_dsa_sha2_128f )
      {
         bytes pk, sk, n( 16, 0x44 );
         detail::slhdsa_keygen_internal( s, n, n, n, pk, sk );
         const auto sig = detail::primary_sign( s, sk, msg, {}, nullptr );
         add( sig.data(), sig.size() );
      }
      const auto canary = canary_public_key( s, "determinism" );
      add( canary.data().data(), canary.data().size() );
   }
   {
      bytes seed( 64, 0x66 ), pk, sk, ct, ss, m( 32, 0x77 );
      detail::mlkem_keygen_derand( seed.data(), pk, sk );
      detail::mlkem_encaps_derand( pk, m.data(), ct, ss );
      add( pk.data(), pk.size() ); add( ct.data(), ct.size() ); add( ss.data(), ss.size() );
   }
   {
      const auto key = fixed_hybrid_key( true );
      std::array<unsigned char, 32> m{};
      const auto enc = detail::hybrid_encapsulate_derand( key.get_public_key(), digest_of( "eph" ), m );
      add( enc.key.data(), enc.key.size() );
   }
   const auto ecdsa_canary = ecdsa_canary_public_key( "determinism" ).serialize();
   add( ecdsa_canary.data(), ecdsa_canary.size() );
   const auto ds = derive_seed( std::vector<char>( 32, 'd' ), scheme::slh_dsa_sha2_128s, "owner", 7 );
   add( ds.data(), 32 );

   BOOST_CHECK_EQUAL( fc::sha256::hash( all.data(), all.size() ).str(),
                      "cff7bb507b0735e1de3028963f1501f619e661362bc1ba89b5bb98fe40dfb8aa" );
}

BOOST_AUTO_TEST_SUITE_END()
