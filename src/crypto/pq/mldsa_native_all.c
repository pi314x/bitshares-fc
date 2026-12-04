/*
 * Monolithic build of the vendored mldsa-native (vendor/mldsa-native, pinned tag)
 * for the ML-DSA parameter sets used by BitShares: ML-DSA-65 and ML-DSA-87.
 * Follows vendor/mldsa-native/examples/monolithic_build_multilevel.
 */
#include "pq_vendor_config.h"

#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED

#define MLD_CONFIG_MULTILEVEL_NO_SHARED
#undef MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
