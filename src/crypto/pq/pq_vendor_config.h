/*
 * Build configuration shared by the vendored post-quantum implementations and the
 * C++ code that calls them. Keep the C compilation units and pq_vendor.hpp in sync
 * by including this file from both.
 *
 * - Portable C code paths only (no native/assembly backends): consensus code must
 *   give identical results on every architecture (POST_QUANTUM.md, item 6).
 * - No randomized APIs: fc supplies all randomness (seeds, hedging randomness)
 *   itself, so the libraries never call a global randombytes() symbol.
 * - Library internals are static; only the namespaced public API is exported.
 */
#ifndef FC_PQ_VENDOR_CONFIG_H
#define FC_PQ_VENDOR_CONFIG_H

/* mldsa-native: ML-DSA-65 and ML-DSA-87 */
#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_NAMESPACE_PREFIX fc_pq_mldsa
#define MLD_CONFIG_NO_RANDOMIZED_API
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

/* mlkem-native: ML-KEM-1024 */
#define MLK_CONFIG_PARAMETER_SET 1024
#define MLK_CONFIG_NAMESPACE_PREFIX fc_pq_mlkem1024
#define MLK_CONFIG_NO_RANDOMIZED_API
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static

#endif
