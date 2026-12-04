/*
 * Forced-include header for the vendored slhdsa-c sources (vendor/slhdsa-c).
 *
 * slhdsa-c exports generic symbol names (sha3, shake, keccak_f1600, sha2_256, ...)
 * that could collide with other libraries linked into bitshares-core. This header
 * prefixes them without modifying the vendored code. The SLH-DSA API itself
 * (slh_*) is already specific enough and keeps its names.
 */
#ifndef FC_PQ_SLH_NAMESPACE_H
#define FC_PQ_SLH_NAMESPACE_H
#define sha2_224                   fc_pq_slh_sha2_224
#define sha2_224_init              fc_pq_slh_sha2_224_init
#define sha2_256                   fc_pq_slh_sha2_256
#define sha2_256_compress          fc_pq_slh_sha2_256_compress
#define sha2_256_copy              fc_pq_slh_sha2_256_copy
#define sha2_256_final_len         fc_pq_slh_sha2_256_final_len
#define sha2_256_final_pad         fc_pq_slh_sha2_256_final_pad
#define sha2_256_init              fc_pq_slh_sha2_256_init
#define sha2_256_update            fc_pq_slh_sha2_256_update
#define sha2_384                   fc_pq_slh_sha2_384
#define sha2_384_init              fc_pq_slh_sha2_384_init
#define sha2_512                   fc_pq_slh_sha2_512
#define sha2_512_224               fc_pq_slh_sha2_512_224
#define sha2_512_224_init          fc_pq_slh_sha2_512_224_init
#define sha2_512_256               fc_pq_slh_sha2_512_256
#define sha2_512_256_init          fc_pq_slh_sha2_512_256_init
#define sha2_512_compress          fc_pq_slh_sha2_512_compress
#define sha2_512_copy              fc_pq_slh_sha2_512_copy
#define sha2_512_final_len         fc_pq_slh_sha2_512_final_len
#define sha2_512_final_pad         fc_pq_slh_sha2_512_final_pad
#define sha2_512_init              fc_pq_slh_sha2_512_init
#define sha2_512_update            fc_pq_slh_sha2_512_update
#define sha3                       fc_pq_slh_sha3
#define sha3_final                 fc_pq_slh_sha3_final
#define sha3_init                  fc_pq_slh_sha3_init
#define sha3_update                fc_pq_slh_sha3_update
#define shake                      fc_pq_slh_shake
#define shake_out                  fc_pq_slh_shake_out
#define keccak_f1600               fc_pq_slh_keccak_f1600
#define keccak_f1600_extract_bytes fc_pq_slh_keccak_f1600_extract_bytes
#define keccak_f1600_xor_bytes     fc_pq_slh_keccak_f1600_xor_bytes
#define hash_slh_sign              fc_pq_slh_hash_slh_sign
#define hash_slh_verify            fc_pq_slh_hash_slh_verify
#endif
