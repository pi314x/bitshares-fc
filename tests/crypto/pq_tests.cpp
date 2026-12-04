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

#include <openssl/core_names.h>
#include <openssl/evp.h>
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

BOOST_AUTO_TEST_SUITE_END()
