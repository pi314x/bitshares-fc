if( ECC_IMPL STREQUAL secp256k1 )
    add_executable( blind all_tests.cpp crypto/blind.cpp )
    target_link_libraries( blind fc )
endif()

add_executable( task_cancel_test all_tests.cpp thread/task_cancel.cpp )
target_link_libraries( task_cancel_test fc )


add_executable( bloom_test all_tests.cpp bloom_test.cpp )
target_link_libraries( bloom_test fc )

add_executable( hmac_test hmac_test.cpp )
target_link_libraries( hmac_test fc )

add_executable( pq_test all_tests.cpp crypto/pq_tests.cpp )
target_link_libraries( pq_test fc )
target_compile_definitions( pq_test PRIVATE FC_PQ_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/crypto/pq_vectors" )

add_executable( ecc_test crypto/ecc_test.cpp )
target_link_libraries( ecc_test fc )

add_executable( ws_test_server ws_test_server.cpp )
target_link_libraries( ws_test_server fc )

add_executable( ws_test_client ws_test_client.cpp )
target_link_libraries( ws_test_client fc )

#add_executable( test_aes aes_test.cpp )
#target_link_libraries( test_aes fc ${rt_library} ${pthread_library} )
#add_executable( test_sleep sleep.cpp )
#target_link_libraries( test_sleep fc )
#add_executable( test_rate_limiting rate_limiting.cpp )
#target_link_libraries( test_rate_limiting fc )

add_executable( all_tests all_tests.cpp
                          compress/compress.cpp
                          crypto/aes_test.cpp
                          crypto/array_initialization_test.cpp
                          crypto/base_n_tests.cpp
                          crypto/bigint_test.cpp
                          crypto/blind.cpp
                          crypto/pq_tests.cpp
                          crypto/rand_test.cpp
                          crypto/sha_tests.cpp
                          io/json_tests.cpp
                          io/stream_tests.cpp
                          io/tcp_test.cpp
                          io/varint_tests.cpp
                          network/ip_tests.cpp
                          network/http/websocket_test.cpp
                          thread/task_cancel.cpp
                          thread/thread_tests.cpp
                          thread/parallel_tests.cpp
                          bloom_test.cpp
                          reflection_tests.cpp
                          safe_tests.cpp
                          serialization_test.cpp
                          stacktrace_test.cpp
                          time_test.cpp
                          utf8_test.cpp
                          variant_test.cpp
                          logging_tests.cpp
                          api_tests.cpp
                          )
target_link_libraries( all_tests fc )
target_compile_definitions( all_tests PRIVATE FC_PQ_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/crypto/pq_vectors" )

# --- Post-quantum assurance builds (see POST_QUANTUM.md) ---
if( FC_PQ_FAULT_INJECTION )
    add_executable( pq_fault_test all_tests.cpp crypto/pq_fault_tests.cpp )
    target_link_libraries( pq_fault_test fc )
endif()

if( FC_PQ_CT_TESTING )
    add_executable( pq_ct_test pq_ct/pq_ct_test.cpp )
    target_include_directories( pq_ct_test PRIVATE ${VALGRIND_INCLUDE_DIR} )
    target_link_libraries( pq_ct_test fc )
endif()

# Statistical timing test (dudect method); run on quiet, dedicated hardware for best results.
add_executable( pq_timing_test pq_timing/pq_timing_test.cpp )
target_link_libraries( pq_timing_test fc )

if( FC_BUILD_FUZZERS )
    if( FC_FUZZING_ENGINE )
        separate_arguments( fc_fuzz_link UNIX_COMMAND "${FC_FUZZING_ENGINE}" )
    else()
        set( fc_fuzz_link -fsanitize=fuzzer )
    endif()
    foreach( fuzzer fuzz_pq_unpack fuzz_pq_verify_diff fuzz_mlkem_decaps_diff fuzz_hybrid_open fuzz_pq_variant )
        add_executable( ${fuzzer} fuzz/${fuzzer}.cpp )
        target_link_libraries( ${fuzzer} fc ${fc_fuzz_link} )
    endforeach()
endif()
