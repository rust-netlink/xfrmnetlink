// SPDX-License-Identifier: MIT

// Some handy strings for specifying xfrm encryption/authentication/compression algorithms.
// Current as of Linux 5.18.10

// Authentication/Integrity
/// Algorithm name for the null authentication algorithm (`digest_null`).
pub const AUTH_ALG_NULL: &str = "digest_null";
/// Algorithm name for HMAC-MD5 authentication.
pub const AUTH_ALG_MD5_HMAC: &str = "hmac(md5)";
/// Algorithm name for HMAC-SHA1 authentication.
pub const AUTH_ALG_SHA1_HMAC: &str = "hmac(sha1)";
/// Algorithm name for HMAC-SHA256 authentication.
pub const AUTH_ALG_SHA2_256_HMAC: &str = "hmac(sha256)";
/// Algorithm name for HMAC-SHA384 authentication.
pub const AUTH_ALG_SHA2_384_HMAC: &str = "hmac(sha384)";
/// Algorithm name for HMAC-SHA512 authentication.
pub const AUTH_ALG_SHA2_512_HMAC: &str = "hmac(sha512)";
/// Algorithm name for HMAC-RIPEMD-160 authentication.
pub const AUTH_ALG_RIPEMD_160_HMAC: &str = "hmac(rmd160)";
/// Algorithm name for AES-XCBC authentication.
pub const AUTH_ALG_AES_XCBC: &str = "xcbc(aes)";
/// Algorithm name for AES-CMAC authentication.
pub const AUTH_ALG_AES_CMAC: &str = "cmac(aes)";
/// Algorithm name for HMAC-SM3 authentication.
pub const AUTH_ALG_SM3_HMAC: &str = "hmac(sm3)";

// Compression
/// Algorithm name for Deflate compression.
pub const COMP_ALG_DEFLATE: &str = "deflate";
/// Algorithm name for LZS compression.
pub const COMP_ALG_LZS: &str = "lzs";
/// Algorithm name for LZJH compression.
pub const COMP_ALG_LZJH: &str = "lzjh";

// Encryption
/// Algorithm name for the null encryption algorithm (`ecb(cipher_null)`).
pub const ENC_ALG_NULL: &str = "ecb(cipher_null)";
/// Algorithm name for DES-CBC encryption.
pub const ENC_ALG_DES_CBC: &str = "cbc(des)";
/// Algorithm name for 3DES-CBC encryption.
pub const ENC_ALG_3DES_CBC: &str = "cbc(des3_ede)";
/// Algorithm name for CAST5-CBC encryption.
pub const ENC_ALG_CAST_CBC: &str = "cbc(cast5)";
/// Algorithm name for Blowfish-CBC encryption.
pub const ENC_ALG_BLOWFISH_CBC: &str = "cbc(blowfish)";
/// Algorithm name for AES-CBC encryption.
pub const ENC_ALG_AES_CBC: &str = "cbc(aes)";
/// Algorithm name for Serpent-CBC encryption.
pub const ENC_ALG_SERPENT_CBC: &str = "cbc(serpent)";
/// Algorithm name for Camellia-CBC encryption.
pub const ENC_ALG_CAMELLIA_CBC: &str = "cbc(camellia)";
/// Algorithm name for Twofish-CBC encryption.
pub const ENC_ALG_TWOFISH_CBC: &str = "cbc(twofish)";
/// Algorithm name for AES-CTR encryption.
pub const ENC_ALG_AES_CTR: &str = "rfc3686(ctr(aes))";
/// Algorithm name for SM4-CBC encryption.
pub const ENC_ALG_SM4_CBC: &str = "cbc(sm4)";

// Encryption (AEAD)
/// Algorithm name for AES-GCM AEAD encryption.
pub const ENC_AEAD_ALG_AES_GCM: &str = "rfc4106(gcm(aes))";
/// Algorithm name for AES-CCM AEAD encryption.
pub const ENC_AEAD_ALG_AES_CCM: &str = "rfc4309(ccm(aes))";
/// Algorithm name for AES-GMAC AEAD authentication.
pub const ENC_AEAD_ALG_NULL_AES_GMAC: &str = "rfc4543(gcm(aes))";
/// Algorithm name for ChaCha20-Poly1305 AEAD encryption.
pub const ENC_AEAD_ALG_CHACHA20_POLY1305: &str = "rfc7539esp(chacha20,poly1305)";
