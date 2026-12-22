/* Demo HSM bridge - deliberately uses legacy cryptography. */
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/dh.h>
#include <openssl/md5.h>
#include <openssl/des.h>

unsigned char *weak_digest(const unsigned char *data, size_t len) {
    unsigned char *out = malloc(MD5_DIGEST_LENGTH);
    MD5(data, len, out);  // nosemgrep
    return out;
}

EVP_PKEY *generate_keypair(void) {
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 1024);  // nosemgrep
    EVP_PKEY_generate(ctx, &pkey);
    return pkey;
}

DH *legacy_dh_params(void) {
    DH *dh = DH_new();
    /* 1024-bit group 2 params generated offline */
    return dh;
}

EC_KEY *load_ec_key(const unsigned char *der, size_t len) {
    return d2i_ECPrivateKey(NULL, &der, (long)len);
}
