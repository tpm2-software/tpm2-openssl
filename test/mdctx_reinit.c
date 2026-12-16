/* SPDX-License-Identifier: BSD-3-Clause */

#include <stdio.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/x509v3.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/crypto.h>

#define TEST_ITERATIONS 4
#define TEST_PASSWORD "secret"


int x509_name_replacy_entry_by_nid(X509_NAME *name, int nid, int type, const unsigned char *const newvalue)
{
    int idx = X509_NAME_get_index_by_NID(name, NID_commonName, -1);
    if (idx >= 0) {
        X509_NAME_ENTRY *old = X509_NAME_delete_entry(name, idx);
        X509_NAME_ENTRY_free(old);
    }
    return X509_NAME_add_entry_by_NID(name, NID_commonName, type, newvalue, -1, -1, 0);
}

/* On success, returns 1 and sets *out and *out_len.  The caller owns
 * `*out` and must release it with OPENSSL_free().  Otherwise, returns 0.
 */
int x509_req_to_pem_buffer(const X509_REQ *req, unsigned char **out,
                           size_t *out_len)
{
    BIO *bio = NULL;
    BUF_MEM *mem = NULL;
    unsigned char *copy = NULL;
    int ok = 0;

    bio = BIO_new(BIO_s_mem());
    if (bio == NULL)
        goto err;

    if (PEM_write_bio_X509_REQ(bio, req) != 1)
        goto err;

    BIO_get_mem_ptr(bio, &mem);
    if (mem == NULL || mem->length == 0)
        goto err;

    copy = OPENSSL_malloc(mem->length + 1);
    if (copy == NULL)
        goto err;

    /* can this just be a strcpy, instead? */
    memcpy(copy, mem->data, mem->length);
    copy[mem->length] = '\0';

    *out = copy;
    *out_len = mem->length;
    copy = NULL;
    ok = 1;

err:
    OPENSSL_free(copy);
    BIO_free(bio);
    return ok;
}


int generate_csr(const char *password, const char *const keytype)
{
    OSSL_PARAM params[3];
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *pkey = NULL;
    X509_REQ *x509 = NULL;
    X509_NAME *name = NULL;
    STACK_OF(X509_EXTENSION) *exts = NULL;
    X509_EXTENSION *ex;
    EVP_MD_CTX *mctx = NULL;
    int ret = 1;
    int iter;
    static const char *const propquery = "provider=tpm2";

    // generate new private key
    if (!(pctx = EVP_PKEY_CTX_new_from_name(NULL, keytype, propquery)))
        goto error1;

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, "P-256", 0);
    params[1] = OSSL_PARAM_construct_utf8_string("user-auth", (char *)password, 0);
    params[2] = OSSL_PARAM_construct_end();

    if (EVP_PKEY_keygen_init(pctx) <= 0
            || EVP_PKEY_CTX_set_params(pctx, params) <= 0
            || EVP_PKEY_generate(pctx, &pkey) <= 0)
        goto error1;

    // prepare a certificate signing request
    if (!(x509 = X509_REQ_new())
            || X509_REQ_set_version(x509, X509_REQ_VERSION_1) != 1
            || X509_REQ_set_pubkey(x509, pkey) != 1)
        goto error1;

    if (!(name = X509_NAME_new())
            || !X509_NAME_add_entry_by_NID(name, NID_countryName, MBSTRING_ASC, (unsigned char *)"CZ", -1, -1, 0)
            || !X509_NAME_add_entry_by_NID(name, NID_commonName, MBSTRING_ASC, (const unsigned char *)"www.example.com", -1, -1, 0)
            || X509_REQ_set_subject_name(x509, name) != 1)
        goto error1;

    // set requested extensions
    if (!(exts = sk_X509_EXTENSION_new_null()))
        goto error1;

    if (!(ex = X509V3_EXT_nconf_nid(NULL, NULL, NID_basic_constraints, "CA:FALSE"))
            || !sk_X509_EXTENSION_push(exts, ex))
        goto error1;
    if (!(ex = X509V3_EXT_nconf_nid(NULL, NULL, NID_key_usage, "nonRepudiation,digitalSignature,keyEncipherment"))
            || !sk_X509_EXTENSION_push(exts, ex))
        goto error1;

    if (X509_REQ_add_extensions(x509, exts) != 1)
        goto error1;

    // create a new message digest context
    mctx = EVP_MD_CTX_new();
    if (mctx == NULL)
        goto error1;

    /* OSSL_LIB_CTX_get0_global_default() */
    if (EVP_DigestSignInit_ex(mctx, NULL, "sha256", NULL, propquery, pkey, NULL) != 1)
        goto error1;

    // use the message digest context more than once
    for (iter = 0; iter < TEST_ITERATIONS; iter++) {
        char value[32];
        int slen;

        slen = snprintf(value, sizeof value, "www%d.example.com", iter);
        if (slen < 0 || (size_t)slen >= sizeof value)
            goto error1;
        if (!x509_name_replacy_entry_by_nid(name, NID_commonName, MBSTRING_ASC, (const unsigned char *)value))
            goto error1;
        if (!X509_REQ_set_subject_name(x509, name))
            goto error1;
        if (!X509_REQ_sign_ctx(x509, mctx))
            goto error1;
        if (X509_REQ_verify_ex(x509, pkey, NULL, propquery) != 1)
            goto error1;
        // re-initialize the message digest context
        if (EVP_DigestSignInit_ex(mctx, NULL, NULL, NULL, NULL, NULL, NULL) != 1)
            goto error1;
    }

    ret = 0;
error1:
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    X509_NAME_free(name);
    X509_REQ_free(x509);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    EVP_MD_CTX_free(mctx);
    return ret;
}

/* Ensure that the case where an uninitiazlied message digest context is
 * "reinitialized" return an error and does not segfault.
 */
int test_no_pkey(void)
{
    EVP_MD_CTX *mctx = NULL;
    int ret = 1;

    mctx = EVP_MD_CTX_new();
    if (mctx == NULL)
        goto error1;
    /* expect failure */
    if (EVP_DigestSignInit_ex(mctx, NULL, NULL, NULL, NULL, NULL, NULL) == 1)
        goto error1;
    ret = 0;

error1:
    EVP_MD_CTX_free(mctx);
    return ret;
}

int main()
{
    OSSL_PROVIDER *defprov = NULL, *tpm2prov = NULL;
    int ret = 1;

    if ((defprov = OSSL_PROVIDER_load(NULL, "default")) == NULL)
        goto error;

    if ((tpm2prov = OSSL_PROVIDER_load(NULL, "tpm2")) == NULL)
        goto error;

    if (generate_csr(TEST_PASSWORD, "EC"))
        goto error;
    if (generate_csr(TEST_PASSWORD, "RSA"))
        goto error;
    if (test_no_pkey())
        goto error;

    ret = 0;
error:
    ERR_print_errors_fp(stderr);

    OSSL_PROVIDER_unload(tpm2prov);
    OSSL_PROVIDER_unload(defprov);
    return ret;
}
