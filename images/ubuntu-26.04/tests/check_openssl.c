/* Smoke test for the `minimal` image: links libssl/libcrypto, loads the
 * default trust store through OpenSSL's compiled-in paths, and does a
 * SHA-256 so libcrypto's default provider is exercised. */
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) { fprintf(stderr, "check-openssl: FAIL: SSL_CTX_new\n"); return 1; }

    if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
        fprintf(stderr, "check-openssl: FAIL: default verify paths\n");
        return 1;
    }
    int n = sk_X509_OBJECT_num(X509_STORE_get0_objects(SSL_CTX_get_cert_store(ctx)));
    if (n < 50) {
        fprintf(stderr, "check-openssl: FAIL: only %d trusted certificates loaded\n", n);
        return 1;
    }

    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    const char *msg = "abc";
    if (EVP_Digest(msg, strlen(msg), md, &mdlen, EVP_sha256(), NULL) != 1 || mdlen != 32 || md[0] != 0xba) {
        fprintf(stderr, "check-openssl: FAIL: SHA-256\n");
        return 1;
    }

    printf("check-openssl: ok (%s, %d trusted certificates)\n", OpenSSL_version(OPENSSL_VERSION), n);
    SSL_CTX_free(ctx);
    return 0;
}
