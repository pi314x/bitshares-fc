/*
 * Shared helpers for the fc::pq libFuzzer targets (built with -DFC_BUILD_FUZZERS=ON, Clang).
 * Run e.g.: tests/fuzz/fuzz_pq_verify_diff -max_total_time=300 corpus/verify
 */
#pragma once
#include <fc/crypto/pq.hpp>
#include <fc/exception/exception.hpp>
#include <fc/io/raw.hpp>
#include <fc/log/logger_config.hpp>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

namespace fuzz {
   /// Abort on a property violation, so that libFuzzer reports and saves the input.
   inline void require( bool ok, const char* what )
   {
      if( !ok )
      {
         std::fprintf( stderr, "fuzz property violated: %s\n", what );
         std::abort();
      }
   }

   inline fc::sha256 fixed_seed( const char* label ) { return fc::sha256::hash( std::string( label ) ); }

   /// Silence fc's logging (expected exceptions are logged otherwise).
   inline void quiet_logging()
   {
      static bool done = false;
      if( !done )
      {
         fc::configure_logging( fc::logging_config() );
         done = true;
      }
   }
}
