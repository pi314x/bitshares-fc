#pragma once
/**
 * @file pq.hpp
 * Post-quantum cryptography for BitShares (see POST_QUANTUM.md and the core plan
 * POST_QUANTUM_MIGRATION.md).
 *
 * - Signatures: ML-DSA (FIPS 204) and SLH-DSA (FIPS 205), pure variants with an
 *   empty context string. The message is the 32-byte transaction digest.
 * - Verification: by the vendored PQ Code Package implementation and, when built
 *   with FC_PQ_DUAL_VERIFY (default), additionally by the pinned OpenSSL >= 3.5.
 *   A signature is valid only if both accept it.
 * - Key encapsulation: ML-KEM-1024 (FIPS 203), and the hybrid KEM of plan section 4.2
 *   (secp256k1-ECDH + ML-KEM-1024, HQC-128 reserved) with AES-256-GCM for memos and P2P.
 *
 * Status: draft implementation of Phase 1 (fc crypto layer). Not used by consensus
 * code yet; requires human review before any hardfork code depends on it.
 */
#include <fc/container/zeroed_array.hpp>
#include <fc/crypto/elliptic.hpp>
#include <fc/crypto/sha256.hpp>
#include <memory>
#include <fc/crypto/sha512.hpp>
#include <fc/exception/exception.hpp>
#include <fc/io/raw_fwd.hpp>
#include <fc/io/varint.hpp>
#include <fc/optional.hpp>

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace fc { namespace pq {

   /// Stable scheme ids. Values are part of the protocol and must never change.
   enum class scheme : uint8_t {
      unknown            = 0,
      ml_dsa_65          = 1,
      ml_dsa_87          = 2,
      slh_dsa_sha2_128s  = 3,
      slh_dsa_sha2_128f  = 4,
      slh_dsa_sha2_192s  = 5,
      slh_dsa_shake_256s = 6
   };

   /// Hardness-assumption family, used for the dual-family authority rule.
   enum class family : uint8_t {
      lattice    = 1,   ///< ML-DSA (module lattices)
      hash_based = 2    ///< SLH-DSA (hash functions only)
   };

   struct scheme_info {
      scheme      id;
      const char* name;              ///< NIST / OpenSSL algorithm name, e.g. "ML-DSA-65"
      family      fam;
      uint32_t    public_key_size;
      uint32_t    private_key_size;  ///< size of the expanded secret key used by the library
      uint32_t    signature_size;
   };

   /// Throws fc::assert_exception for unknown or unsupported schemes.
   const scheme_info&         get_scheme_info( scheme s );
   bool                       is_supported( uint8_t scheme_id );
   const std::vector<scheme>& supported_schemes();

   /// First byte of a key commitment is commitment_prefix_base + scheme id. Compressed
   /// secp256k1 keys start with 0x02 / 0x03, so the two can never be confused.
   constexpr uint8_t commitment_prefix_base = 0x10;

   using commitment_type          = zero_initialized_array<unsigned char, 33>;
   using recovery_commitment_type = zero_initialized_array<unsigned char, 64>;
   using seed_type                = fc::sha256;   ///< 32-byte key-generation seed

   class signature
   {
      public:
         signature() = default;
         signature( scheme s, std::vector<char> data );   ///< checks the exact size

         scheme                   get_scheme()const { return _scheme; }
         const std::vector<char>& data()const       { return _data; }
         bool                     valid()const      { return _scheme != scheme::unknown; }

         friend bool operator==( const signature& a, const signature& b )
         { return a._scheme == b._scheme && a._data == b._data; }
      private:
         scheme            _scheme = scheme::unknown;
         std::vector<char> _data;
   };

   class public_key
   {
      public:
         public_key() = default;
         public_key( scheme s, std::vector<char> data );  ///< checks the exact size

         scheme                   get_scheme()const { return _scheme; }
         const std::vector<char>& data()const       { return _data; }
         bool                     valid()const      { return _scheme != scheme::unknown; }

         /// (commitment_prefix_base + scheme) || SHA3-256(public key)
         commitment_type commitment()const;

         /// Verifies a signature over a 32-byte digest (pure variant, empty context).
         /// With FC_PQ_DUAL_VERIFY, both independent implementations must accept.
         bool verify( const fc::sha256& digest, const signature& sig )const;

         friend bool operator==( const public_key& a, const public_key& b )
         { return a._scheme == b._scheme && a._data == b._data; }
         friend bool operator!=( const public_key& a, const public_key& b ) { return !(a == b); }
         friend bool operator<( const public_key& a, const public_key& b )
         { return a._scheme != b._scheme ? a._scheme < b._scheme : a._data < b._data; }
      private:
         scheme            _scheme = scheme::unknown;
         std::vector<char> _data;
   };

   /**
    * A private key. Only the 32-byte seed is the long-term secret (wallets store the
    * seed, not the expanded key). The expanded secret key is wiped on destruction.
    */
   class private_key
   {
      public:
         private_key() = default;
         ~private_key();
         private_key( const private_key& o );
         private_key( private_key&& o ) noexcept;
         private_key& operator=( const private_key& o );
         private_key& operator=( private_key&& o ) noexcept;

         /// New key from the OpenSSL CSPRNG.
         static private_key generate( scheme s );
         /// Deterministic key from a 32-byte seed (FIPS 204 / 205 seed-based key generation).
         static private_key from_seed( scheme s, const seed_type& seed );

         scheme            get_scheme()const     { return _scheme; }
         const seed_type&  get_seed()const       { return _seed; }
         const public_key& get_public_key()const { return _public_key; }
         bool              valid()const          { return _scheme != scheme::unknown; }

         /// Hedged signature (fresh randomness mixed with the key) over a 32-byte digest.
         signature sign( const fc::sha256& digest )const;
      private:
         void wipe();

         scheme                     _scheme = scheme::unknown;
         seed_type                  _seed;
         std::vector<unsigned char> _secret;   ///< expanded secret key
         public_key                 _public_key;
   };

   /**
    * Wallet key derivation:
    * HKDF-SHA-512( master_seed, "BTS-PQ/" || scheme name || "/" || role || "/" || index ).
    * The master seed must have at least 32 bytes of entropy. The recovery seed must be
    * generated independently and never derived from the master seed.
    */
   seed_type derive_seed( const std::vector<char>& master_seed, scheme s,
                          const std::string& role, uint32_t index );

   /// SHA-256(pk || salt) || SHA3-256(pk || salt), used for hidden recovery keys.
   recovery_commitment_type recovery_commitment( const public_key& pk, const std::vector<char>& salt );

   /**
    * Canary public key with no known private key ("nothing up my sleeve"):
    * SHAKE256( "BTS-PQ-CANARY/" || scheme name || "/" || published_seed ). Every byte
    * string of the right length is a well-formed ML-DSA or SLH-DSA public key.
    */
   public_key canary_public_key( scheme s, const std::string& published_seed );

   /**
    * ECDSA canary public key with no known private key: the first x in
    * SHA-256( "BTS-PQ-CANARY/secp256k1/" || published_seed || "/" || counter ), counter = 0, 1, ...
    * that is the x-coordinate of a secp256k1 point, with even y (prefix 0x02). This is the
    * usual try-and-increment "nothing up my sleeve" construction; the input is public, so
    * its variable running time leaks nothing.
    */
   fc::ecc::public_key ecdsa_canary_public_key( const std::string& published_seed );

   /// SHA3-256 (FIPS 202), as used for key commitments.
   fc::sha256 sha3_256( const char* data, size_t size );

   /// Incremental SHA3-256 (FIPS 202), for inputs too large to buffer (such as the chain state
   /// hash of BSIP PQ-C section 6). result() finishes the hash; write() after it is an error.
   class sha3_256_encoder
   {
   public:
      sha3_256_encoder();
      ~sha3_256_encoder();
      sha3_256_encoder( const sha3_256_encoder& ) = delete;
      sha3_256_encoder& operator=( const sha3_256_encoder& ) = delete;
      void write( const char* data, size_t size );
      void put( char c ) { write( &c, 1 ); }
      fc::sha256 result();
   private:
      struct impl;
      std::unique_ptr<impl> my;
   };

   /// HKDF-SHA-512 (RFC 5869, SP 800-56C) with an empty salt, for key schedules built on
   /// fc::pq (e.g. the P2P hybrid handshake). out_len <= 255 * 64.
   std::vector<unsigned char> hkdf_sha512( const std::vector<unsigned char>& ikm, const std::string& info,
                                           size_t out_len );

   /**
    * Constant-time secp256k1 ECDH, returning SHA-512(x), the value fc's ECDH has always
    * returned. fc::ecc::private_key::get_shared_secret (memos, P2P sockets) uses this
    * function; it used to multiply with the variable-time secp256k1_ecmult, whose timing
    * depends on the secret scalar. This one uses OpenSSL's constant-time Montgomery ladder.
    * Throws for an invalid peer key.
    */
   fc::sha512 ecdh_shared_secret( const fc::ecc::private_key& own, const fc::ecc::public_key& peer );

   /**
    * Light profile only (plan section 6.12): password-derived master seed.
    *
    * Password-derived keys are forbidden for PQ authorities in general; the light profile
    * allows them with strong stretching and a high-entropy minimum:
    *   master_seed = Argon2id( password, salt = "BTS-PQ-LIGHT/v1/" || account_name,
    *                           t, m, p, 64 bytes )             (RFC 9106)
    * The result feeds derive_seed(). Weak passwords and parameters below the minimums
    * are refused.
    */
   struct argon2id_params {
      uint32_t memory_kib = 1024 * 1024;   ///< 1 GiB (RFC 9106 recommends 2 GiB at t = 1)
      uint32_t iterations = 3;
      uint32_t lanes      = 4;
   };
   constexpr uint32_t argon2id_min_memory_kib  = 256 * 1024;   ///< 256 MiB
   constexpr uint32_t argon2id_min_iterations  = 3;
   constexpr double   light_profile_min_password_bits = 80.0;

   /**
    * Conservative entropy estimate in bits: length (capped at twice the number of distinct
    * characters, so repetitions do not count) times log2 of the character pool in use.
    * This is a floor check only; wallets should add a dictionary-based strength meter.
    */
   double estimate_password_entropy_bits( const std::string& password );

   std::vector<char> light_profile_master_seed( const std::string& password, const std::string& account_name,
                                                const argon2id_params& params = argon2id_params() );

   /**
    * Number of signatures on which the two independent verifiers disagreed since the process
    * started. Each disagreement is treated as an invalid signature and logged; node operators
    * must alert on any non-zero value (it means a bug in one implementation or an attack).
    */
   uint64_t verifier_disagreement_count();

   /// ML-KEM-1024 (FIPS 203).
   namespace kem {
      constexpr size_t public_key_size    = 1568;
      constexpr size_t secret_key_size    = 3168;
      constexpr size_t ciphertext_size    = 1568;
      constexpr size_t shared_secret_size = 32;
      constexpr size_t keygen_seed_size   = 64;   ///< d || z
      constexpr size_t encaps_seed_size   = 32;   ///< m

      struct encapsulation {
         std::vector<char> ciphertext;
         fc::sha256        shared_secret;
      };

      class private_key
      {
         public:
            private_key() = default;
            ~private_key();
            private_key( const private_key& o ) = default;
            private_key& operator=( const private_key& o ) = default;

            static private_key generate();
            static private_key from_seed( const std::array<unsigned char, keygen_seed_size>& seed );

            const std::vector<char>& get_public_key()const { return _public_key; }
            bool                     valid()const          { return !_secret.empty(); }

            /// Implicit rejection per FIPS 203: an invalid ciphertext yields a
            /// pseudorandom shared secret, not an error.
            fc::sha256 decapsulate( const std::vector<char>& ciphertext )const;
         private:
            std::vector<unsigned char> _secret;
            std::vector<char>          _public_key;
      };

      /// Checks the public key (FIPS 203 input validation) and encapsulates.
      encapsulation encapsulate( const std::vector<char>& public_key );
   }

   /**
    * Hybrid KEM for memos and P2P (plan section 4.2, SP 800-227 / SP 800-56C):
    *
    *   K = HKDF-SHA-512( ikm  = ss_ecdh || ss_mlkem [ || ss_hqc ],
    *                     info = "BTS-KEM-v2" || (id || ct) for each component, ascending id
    *                            || recipient public key commitment,
    *                     L = 64 )
    *
    * K stays secret as long as any one component is unbroken. ML-KEM-1024 is mandatory; the
    * secp256k1-ECDH component is optional so that it can be dropped at the ECDSA sunset. The
    * components a sender uses must equal the recipient key's components (no downgrade).
    * Sealing uses AES-256-GCM with key = K[0..32) and nonce = K[32..44); K is fresh for every
    * message, so the nonce never repeats under one key.
    */
   namespace hybrid {
      /// Stable component ids. Values are part of the protocol and must never change.
      enum class component : uint8_t {
         ecdh_secp256k1 = 1,   ///< ct = ephemeral compressed public key (33 bytes), ss = SHA-512(x)
         ml_kem_1024    = 2,   ///< FIPS 203
         hqc_128        = 3    ///< reserved until NIST publishes the HQC standard; rejected today
      };
      bool is_supported( component c );
      /// Exact ciphertext size of a supported component.
      size_t ciphertext_size( component c );

      constexpr size_t key_size    = 64;   ///< size of K
      constexpr size_t aes_key_size = 32;
      constexpr size_t nonce_size  = 12;
      constexpr size_t tag_size    = 16;
      using key_type = zero_initialized_array<unsigned char, key_size>;

      struct public_key {
         fc::optional<fc::ecc::public_key> ecdh;    ///< absent after the ECDSA sunset
         std::vector<char>                 mlkem;   ///< ML-KEM-1024 encapsulation key, required

         std::vector<component> components()const;
         /// SHA3-256( "BTS-KEM-v2/PK" || (id || public key) for each component ).
         fc::sha256 commitment()const;
      };

      class private_key {
         public:
            static private_key generate( bool with_ecdh = true );
            static private_key from_parts( const fc::optional<fc::ecc::private_key>& ecdh,
                                           const kem::private_key& mlkem );
            /// Wallet derivation from the master seed (at least 32 bytes):
            ///   ECDH secret  = HKDF-SHA-512( master, "BTS-PQ/secp256k1-ECDH/" || role || "/" || index, 32 )
            ///   ML-KEM seed  = HKDF-SHA-512( master, "BTS-PQ/ML-KEM-1024/" || role || "/" || index, 64 )
            static private_key derive( const std::vector<char>& master_seed, const std::string& role,
                                       uint32_t index, bool with_ecdh = true );
            public_key get_public_key()const;
            const fc::optional<fc::ecc::private_key>& ecdh()const  { return _ecdh; }
            const kem::private_key&                   mlkem()const { return _mlkem; }
         private:
            fc::optional<fc::ecc::private_key> _ecdh;
            kem::private_key                   _mlkem;
      };

      struct component_ciphertext {
         component         id = component::ml_kem_1024;
         std::vector<char> data;
      };

      struct encapsulation {
         std::vector<component_ciphertext> ciphertexts;   ///< ascending component id
         key_type                          key;
      };

      encapsulation encapsulate( const public_key& recipient );
      /// Throws if the ciphertext components do not match the recipient key or are malformed.
      key_type decapsulate( const private_key& recipient, const std::vector<component_ciphertext>& ciphertexts );

      struct sealed_message {
         std::vector<component_ciphertext>  kem_ciphertexts;
         std::vector<char>                  ciphertext;   ///< AES-256-GCM output, same length as plaintext
         std::array<unsigned char, tag_size> tag{};
      };

      /// aad is authenticated but not encrypted (e.g. sender, recipient and memo version).
      sealed_message seal( const public_key& recipient, const std::vector<char>& plaintext,
                           const std::vector<char>& aad );
      /// Throws fc::exception if the message was modified or is not for this key.
      std::vector<char> open( const private_key& recipient, const sealed_message& msg,
                              const std::vector<char>& aad );
   }

#ifdef FC_PQ_FAULT_INJECTION
   /// Test-only build (FC_PQ_FAULT_INJECTION=ON, never for nodes): forces one verifier to
   /// return the wrong answer, to test the disagreement path.
   namespace testing {
      enum class verifier_fault { none, flip_primary, flip_openssl };
      void set_verifier_fault( verifier_fault f );
   }
#endif

   /// Low-level entry points with explicit context and randomness, for test vectors.
   namespace detail {
      /// The former, VARIABLE-TIME secp256k1 ECDH (secp256k1_ec_pubkey_tweak_mul). Tests only:
      /// reference value for compatibility checks and positive control of the timing test.
      /// fc::ecc::private_key::get_shared_secret now uses ecdh_shared_secret.
      fc::sha512 ecdh_shared_secret_vartime_reference( const fc::ecc::private_key& own,
                                                       const fc::ecc::public_key& peer );
      void mldsa_keygen_internal( scheme s, const unsigned char xi[32],
                                  std::vector<unsigned char>& pk, std::vector<unsigned char>& sk );
      void slhdsa_keygen_internal( scheme s, const std::vector<unsigned char>& sk_seed,
                                   const std::vector<unsigned char>& sk_prf,
                                   const std::vector<unsigned char>& pk_seed,
                                   std::vector<unsigned char>& pk, std::vector<unsigned char>& sk );
      /// rnd == nullptr selects the deterministic variant. rnd has 32 bytes (ML-DSA)
      /// or n bytes (SLH-DSA).
      std::vector<unsigned char> primary_sign( scheme s, const std::vector<unsigned char>& sk,
                                               const std::vector<unsigned char>& msg,
                                               const std::vector<unsigned char>& ctx,
                                               const unsigned char* rnd );
      bool primary_verify( scheme s, const unsigned char* pk, size_t pk_size,
                           const unsigned char* msg, size_t msg_size,
                           const unsigned char* ctx, size_t ctx_size,
                           const unsigned char* sig, size_t sig_size );
      bool openssl_verify( scheme s, const unsigned char* pk, size_t pk_size,
                           const unsigned char* msg, size_t msg_size,
                           const unsigned char* ctx, size_t ctx_size,
                           const unsigned char* sig, size_t sig_size );
      void mlkem_keygen_derand( const unsigned char seed[64],
                                std::vector<unsigned char>& pk, std::vector<unsigned char>& sk );
      void mlkem_encaps_derand( const std::vector<unsigned char>& pk, const unsigned char m[32],
                                std::vector<unsigned char>& ct, std::vector<unsigned char>& ss );
      void mlkem_decaps( const std::vector<unsigned char>& sk, const std::vector<unsigned char>& ct,
                         std::vector<unsigned char>& ss );
      /// FIPS 203 input checks (section 7.2 / 7.3).
      bool mlkem_check_public_key( const std::vector<unsigned char>& pk );
      bool mlkem_check_secret_key( const std::vector<unsigned char>& sk );
      /// Hybrid encapsulation with explicit randomness (ephemeral ECDH secret, ML-KEM m).
      hybrid::encapsulation hybrid_encapsulate_derand( const hybrid::public_key& recipient,
                                                       const fc::sha256& ecdh_ephemeral_secret,
                                                       const std::array<unsigned char, 32>& mlkem_m );
      /// Raw Argon2id (RFC 9106) without the light-profile minimums, for test vectors.
      std::vector<unsigned char> argon2id( const std::vector<unsigned char>& password,
                                           const std::vector<unsigned char>& salt,
                                           const std::vector<unsigned char>& secret,
                                           const std::vector<unsigned char>& associated_data,
                                           uint32_t iterations, uint32_t memory_kib, uint32_t lanes,
                                           size_t out_len );
      /// The combiner alone: K from the component shared secrets and ciphertexts.
      hybrid::key_type hybrid_combine( const std::vector<std::pair<hybrid::component, std::vector<unsigned char>>>& shared_secrets,
                                       const std::vector<hybrid::component_ciphertext>& ciphertexts,
                                       const fc::sha256& recipient_commitment );
   }

} } // fc::pq

namespace fc {
   void to_variant( const pq::public_key& var, variant& vo, uint32_t max_depth );
   void from_variant( const variant& var, pq::public_key& vo, uint32_t max_depth );
   void to_variant( const pq::signature& var, variant& vo, uint32_t max_depth );
   void from_variant( const variant& var, pq::signature& vo, uint32_t max_depth );

   namespace raw {
      namespace detail {
         /// Strict varint reader for PQ wire types: rejects overlong (non-canonical)
         /// encodings and values above 32 bits, so that every value has exactly one
         /// encoding (no malleability). fc::unsigned_int itself is left unchanged because
         /// historical data depends on it.
         template<typename Stream>
         uint32_t unpack_canonical_varint32( Stream& s )
         {
            uint64_t v = 0;
            unsigned shift = 0, count = 0;
            uint8_t b = 0;
            do {
               s.read( reinterpret_cast<char*>( &b ), 1 );
               FC_ASSERT( ++count <= 5, "Varint too long" );
               v |= uint64_t( b & 0x7f ) << shift;
               shift += 7;
            } while( b & 0x80 );
            FC_ASSERT( count == 1 || b != 0, "Non-canonical varint" );
            FC_ASSERT( v <= 0xffffffffULL, "Varint out of range" );
            return static_cast<uint32_t>( v );
         }

         /// Writes scheme id, length and data.
         template<typename Stream>
         void pack_pq( Stream& s, fc::pq::scheme sch, const std::vector<char>& data )
         {
            const uint8_t id = static_cast<uint8_t>( sch );
            s.write( reinterpret_cast<const char*>( &id ), 1 );
            fc::raw::pack( s, fc::unsigned_int( static_cast<uint32_t>( data.size() ) ) );
            if( !data.empty() )
               s.write( data.data(), data.size() );
         }

         /// Reads scheme id, length and data. The length must equal the scheme's fixed
         /// size and is checked *before* any memory is allocated.
         template<typename Stream>
         void unpack_pq( Stream& s, fc::pq::scheme& sch, std::vector<char>& data, bool is_signature )
         {
            uint8_t id = 0;
            s.read( reinterpret_cast<char*>( &id ), 1 );
            FC_ASSERT( fc::pq::is_supported( id ), "Unsupported post-quantum scheme ${id}", ("id",id) );
            sch = static_cast<fc::pq::scheme>( id );
            const auto& info = fc::pq::get_scheme_info( sch );
            const uint32_t expected = is_signature ? info.signature_size : info.public_key_size;
            const uint32_t len = unpack_canonical_varint32( s );
            FC_ASSERT( len == expected, "Invalid length ${l} for ${n}, expected ${e}",
                       ("l",len)("n",info.name)("e",expected) );
            data.resize( expected );
            s.read( data.data(), expected );
         }
      }

      template<typename Stream>
      void pack( Stream& s, const fc::pq::hybrid::component_ciphertext& c, uint32_t _max_depth )
      {
         FC_ASSERT( _max_depth > 0 );
         FC_ASSERT( fc::pq::hybrid::is_supported( c.id ) && c.data.size() == fc::pq::hybrid::ciphertext_size( c.id ),
                    "Invalid hybrid KEM ciphertext" );
         const uint8_t id = static_cast<uint8_t>( c.id );
         s.write( reinterpret_cast<const char*>( &id ), 1 );
         s.write( c.data.data(), c.data.size() );   // fixed size per component: no length prefix
      }

      template<typename Stream>
      void unpack( Stream& s, fc::pq::hybrid::component_ciphertext& c, uint32_t _max_depth )
      {
         FC_ASSERT( _max_depth > 0 );
         uint8_t id = 0;
         s.read( reinterpret_cast<char*>( &id ), 1 );
         const auto comp = static_cast<fc::pq::hybrid::component>( id );
         FC_ASSERT( fc::pq::hybrid::is_supported( comp ), "Unsupported hybrid KEM component ${id}", ("id",id) );
         c.id = comp;
         c.data.resize( fc::pq::hybrid::ciphertext_size( comp ) );
         s.read( c.data.data(), c.data.size() );
      }

      /// Hybrid public key: count, then (component id || fixed-size key) in ascending order.
      template<typename Stream>
      void pack( Stream& s, const fc::pq::hybrid::public_key& pk, uint32_t _max_depth )
      {
         FC_ASSERT( _max_depth > 0 );
         FC_ASSERT( pk.mlkem.size() == fc::pq::kem::public_key_size, "Hybrid key needs an ML-KEM-1024 component" );
         const uint8_t count = pk.ecdh.valid() ? 2 : 1;
         s.write( reinterpret_cast<const char*>( &count ), 1 );
         if( pk.ecdh.valid() )
         {
            const uint8_t id = static_cast<uint8_t>( fc::pq::hybrid::component::ecdh_secp256k1 );
            s.write( reinterpret_cast<const char*>( &id ), 1 );
            const auto data = pk.ecdh->serialize();
            s.write( reinterpret_cast<const char*>( data.data() ), data.size() );
         }
         const uint8_t id = static_cast<uint8_t>( fc::pq::hybrid::component::ml_kem_1024 );
         s.write( reinterpret_cast<const char*>( &id ), 1 );
         s.write( pk.mlkem.data(), pk.mlkem.size() );
      }

      template<typename Stream>
      void unpack( Stream& s, fc::pq::hybrid::public_key& pk, uint32_t _max_depth )
      {
         FC_ASSERT( _max_depth > 0 );
         uint8_t count = 0, id = 0;
         s.read( reinterpret_cast<char*>( &count ), 1 );
         FC_ASSERT( count == 1 || count == 2, "Invalid number of hybrid key components" );
         pk = fc::pq::hybrid::public_key();
         if( count == 2 )
         {
            s.read( reinterpret_cast<char*>( &id ), 1 );
            FC_ASSERT( id == static_cast<uint8_t>( fc::pq::hybrid::component::ecdh_secp256k1 ), "Invalid hybrid key" );
            fc::ecc::public_key_data data;
            s.read( reinterpret_cast<char*>( data.data() ), data.size() );
            pk.ecdh = fc::ecc::public_key( data );
         }
         s.read( reinterpret_cast<char*>( &id ), 1 );
         FC_ASSERT( id == static_cast<uint8_t>( fc::pq::hybrid::component::ml_kem_1024 ), "Invalid hybrid key" );
         pk.mlkem.resize( fc::pq::kem::public_key_size );
         s.read( pk.mlkem.data(), pk.mlkem.size() );
      }

      template<typename Stream>
      void pack( Stream& s, const fc::pq::hybrid::sealed_message& m, uint32_t _max_depth )
      {
         FC_ASSERT( _max_depth > 0 );
         FC_ASSERT( !m.kem_ciphertexts.empty() && m.kem_ciphertexts.size() <= 3 );
         fc::raw::pack( s, fc::unsigned_int( static_cast<uint32_t>( m.kem_ciphertexts.size() ) ) );
         for( const auto& c : m.kem_ciphertexts )
            fc::raw::pack( s, c, _max_depth - 1 );
         fc::raw::pack( s, m.ciphertext, _max_depth - 1 );
         s.write( reinterpret_cast<const char*>( m.tag.data() ), m.tag.size() );
      }

      template<typename Stream>
      void unpack( Stream& s, fc::pq::hybrid::sealed_message& m, uint32_t _max_depth )
      {
         FC_ASSERT( _max_depth > 0 );
         const uint32_t count = detail::unpack_canonical_varint32( s );
         FC_ASSERT( count >= 1 && count <= 3, "Invalid number of hybrid KEM components" );
         m.kem_ciphertexts.resize( count );
         for( size_t i = 0; i < count; ++i )
         {
            fc::raw::unpack( s, m.kem_ciphertexts[i], _max_depth - 1 );
            FC_ASSERT( i == 0 || m.kem_ciphertexts[i - 1].id < m.kem_ciphertexts[i].id,
                       "Hybrid KEM components must be unique and in ascending order" );
         }
         const uint32_t len = detail::unpack_canonical_varint32( s );
         FC_ASSERT( len < MAX_ARRAY_ALLOC_SIZE, "Hybrid message too large" );
         m.ciphertext.resize( len );
         if( len > 0 )
            s.read( m.ciphertext.data(), len );
         s.read( reinterpret_cast<char*>( m.tag.data() ), m.tag.size() );
      }

      template<typename Stream>
      void pack( Stream& s, const fc::pq::public_key& pk, uint32_t _max_depth )
      {
         FC_ASSERT( _max_depth > 0 );
         FC_ASSERT( pk.valid(), "Cannot serialize an empty post-quantum public key" );
         detail::pack_pq( s, pk.get_scheme(), pk.data() );
      }

      template<typename Stream>
      void unpack( Stream& s, fc::pq::public_key& pk, uint32_t _max_depth )
      {
         FC_ASSERT( _max_depth > 0 );
         fc::pq::scheme sch;
         std::vector<char> data;
         detail::unpack_pq( s, sch, data, false );
         pk = fc::pq::public_key( sch, std::move( data ) );
      }

      template<typename Stream>
      void pack( Stream& s, const fc::pq::signature& sig, uint32_t _max_depth )
      {
         FC_ASSERT( _max_depth > 0 );
         FC_ASSERT( sig.valid(), "Cannot serialize an empty post-quantum signature" );
         detail::pack_pq( s, sig.get_scheme(), sig.data() );
      }

      template<typename Stream>
      void unpack( Stream& s, fc::pq::signature& sig, uint32_t _max_depth )
      {
         FC_ASSERT( _max_depth > 0 );
         fc::pq::scheme sch;
         std::vector<char> data;
         detail::unpack_pq( s, sch, data, true );
         sig = fc::pq::signature( sch, std::move( data ) );
      }
   }
}

#include <fc/reflect/reflect.hpp>
FC_REFLECT_ENUM( fc::pq::scheme, (unknown)(ml_dsa_65)(ml_dsa_87)(slh_dsa_sha2_128s)(slh_dsa_sha2_128f)
                                 (slh_dsa_sha2_192s)(slh_dsa_shake_256s) )
FC_REFLECT_ENUM( fc::pq::family, (lattice)(hash_based) )
FC_REFLECT_ENUM( fc::pq::hybrid::component, (ecdh_secp256k1)(ml_kem_1024)(hqc_128) )
FC_REFLECT_TYPENAME( fc::pq::hybrid::component_ciphertext )
FC_REFLECT_TYPENAME( fc::pq::hybrid::sealed_message )
FC_REFLECT_TYPENAME( fc::pq::hybrid::public_key )
FC_REFLECT_TYPENAME( fc::pq::public_key )
FC_REFLECT_TYPENAME( fc::pq::signature )
