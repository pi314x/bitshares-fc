/*
 * Fault-injection tests for the dual-verification rule (fc::pq). Built only with
 * -DFC_PQ_FAULT_INJECTION=ON, which is refused for consensus builds.
 *
 * The rule (POST_QUANTUM_MIGRATION.md section 7.1): a signature is valid only if both
 * independent verifiers accept it; a disagreement makes it invalid, is counted and logged,
 * and never stops the process.
 */
#include <boost/test/unit_test.hpp>

#include <fc/crypto/pq.hpp>

#ifndef FC_PQ_FAULT_INJECTION
#error "pq_fault_tests.cpp needs FC_PQ_FAULT_INJECTION"
#endif

using namespace fc::pq;

namespace {
   struct fault_guard {
      explicit fault_guard( testing::verifier_fault f ) { testing::set_verifier_fault( f ); }
      ~fault_guard() { testing::set_verifier_fault( testing::verifier_fault::none ); }
   };
}

BOOST_AUTO_TEST_SUITE( fc_pq_fault )

BOOST_AUTO_TEST_CASE( disagreement_makes_signature_invalid )
{
   for( auto s : { scheme::ml_dsa_65, scheme::slh_dsa_sha2_128f } )
   {
      BOOST_TEST_CONTEXT( get_scheme_info( s ).name )
      {
         const auto key = private_key::from_seed( s, fc::sha256::hash( std::string( "fault" ) ) );
         const auto digest = fc::sha256::hash( std::string( "msg" ) );
         const auto good = key.sign( digest );
         auto bad_data = good.data();
         bad_data[10] ^= 1;
         const signature bad( s, bad_data );

         BOOST_CHECK( key.get_public_key().verify( digest, good ) );
         BOOST_CHECK( !key.get_public_key().verify( digest, bad ) );
         const uint64_t before = verifier_disagreement_count();

         {
            // The primary rejects a valid signature: invalid, one disagreement.
            fault_guard g( testing::verifier_fault::flip_primary );
            BOOST_CHECK( !key.get_public_key().verify( digest, good ) );
            BOOST_CHECK_EQUAL( verifier_disagreement_count(), before + 1 );
            // The primary accepts a forged signature that OpenSSL rejects: still invalid.
            BOOST_CHECK( !key.get_public_key().verify( digest, bad ) );
            BOOST_CHECK_EQUAL( verifier_disagreement_count(), before + 2 );
         }
         {
            // Same with OpenSSL as the faulty verifier.
            fault_guard g( testing::verifier_fault::flip_openssl );
            BOOST_CHECK( !key.get_public_key().verify( digest, good ) );
            BOOST_CHECK( !key.get_public_key().verify( digest, bad ) );
            BOOST_CHECK_EQUAL( verifier_disagreement_count(), before + 4 );
         }

         // After the fault is gone, everything is back to normal and nothing is counted.
         BOOST_CHECK( key.get_public_key().verify( digest, good ) );
         BOOST_CHECK( !key.get_public_key().verify( digest, bad ) );
         BOOST_CHECK_EQUAL( verifier_disagreement_count(), before + 4 );
      }
   }
}

BOOST_AUTO_TEST_SUITE_END()
