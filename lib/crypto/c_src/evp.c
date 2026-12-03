/*
 * %CopyrightBegin%
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright Ericsson AB 2010-2026. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * %CopyrightEnd%
 */
#include <ctype.h>

#include "evp.h"
#include "bn.h"
#include "pkey.h"

#if defined(HAS_AWSLC) && defined(HAVE_ML_KEM)
static int aws_lc_kem_nid(ERL_NIF_TERM alg)
{
    if (alg == atom_mlkem512) {
        return NID_MLKEM512;
    }
    if (alg == atom_mlkem768) {
        return NID_MLKEM768;
    }
    if (alg == atom_mlkem1024) {
        return NID_MLKEM1024;
    }
    return NID_undef;
}

static int aws_lc_kem_key_sizes(int nid, size_t *public_key_len,
                                size_t *secret_key_len)
{
    /* FIPS 203, Table 3. */
    switch (nid) {
    case NID_MLKEM512:
        *public_key_len = 800;
        *secret_key_len = 1632;
        return 1;
    case NID_MLKEM768:
        *public_key_len = 1184;
        *secret_key_len = 2400;
        return 1;
    case NID_MLKEM1024:
        *public_key_len = 1568;
        *secret_key_len = 3168;
        return 1;
    default:
        return 0;
    }
}

/* H(ek) and z are each 32 bytes in a FIPS 203 decapsulation key. */
#define AWS_LC_MLKEM_DK_TRAILER_LEN 64

/*
 * Import a FIPS 203 decapsulation key. The key contains the matching
 * encapsulation key, so build both halves and run the pairwise consistency
 * test that AWS-LC's raw-key constructors do not perform themselves.
 */
static EVP_PKEY *aws_lc_kem_import_private_key(ErlNifEnv* env,
                                               int nid,
                                               const ErlNifBinary *priv,
                                               int arg_num,
                                               ERL_NIF_TERM *err_return)
{
    EVP_PKEY *pkey;
    size_t public_key_len, secret_key_len;

    if (!aws_lc_kem_key_sizes(nid, &public_key_len, &secret_key_len)) {
        assign_goto(*err_return, err, EXCP_BADARG_N(env, arg_num, "Invalid private key"));
    }
    if (priv->size != secret_key_len) {
        assign_goto(*err_return, err, EXCP_BADARG_N(env, arg_num, "Invalid private key size"));
    }

    pkey = EVP_PKEY_kem_new_raw_key(nid,
                                    priv->data + priv->size - public_key_len -
                                        AWS_LC_MLKEM_DK_TRAILER_LEN,
                                    public_key_len,
                                    priv->data, priv->size);
    if (pkey == NULL) {
        assign_goto(*err_return, err, EXCP_ERROR_N(env, arg_num, "Can't create PKEY from raw key"));
    }

    if (EVP_PKEY_kem_check_key(pkey) != 1) {
        EVP_PKEY_free(pkey);
        assign_goto(*err_return, err, EXCP_BADARG_N(env, arg_num, "Invalid private key"));
    }

    return pkey;

 err:
    return NULL;
}

static ERL_NIF_TERM aws_lc_kem_generate_key(ErlNifEnv* env,
                                            ERL_NIF_TERM alg,
                                            ERL_NIF_TERM priv_arg)
{
    int nid = aws_lc_kem_nid(alg);
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    ErlNifBinary priv;
    size_t public_key_len, secret_key_len;
    size_t key_len;
    unsigned char *out_pub = NULL, *out_priv = NULL;
    ERL_NIF_TERM public_bin, private_bin, ret;

    if (nid == NID_undef) {
        assign_goto(ret, err, EXCP_BADARG_N(env, 0, "Bad key type"));
    }
    if (!aws_lc_kem_key_sizes(nid, &public_key_len, &secret_key_len)) {
        assign_goto(ret, err, EXCP_BADARG_N(env, 0, "Bad key type"));
    }

    if (priv_arg == atom_undefined) {
        if ((ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, NULL)) == NULL) {
            assign_goto(ret, err, EXCP_ERROR(env, "Can't make context"));
        }
        if (EVP_PKEY_CTX_kem_set_params(ctx, nid) != 1) {
            assign_goto(ret, err, EXCP_ERROR(env, "Can't set KEM parameters"));
        }
        if (EVP_PKEY_keygen_init(ctx) != 1) {
            assign_goto(ret, err, EXCP_ERROR(env, "Can't EVP_PKEY_keygen_init"));
        }
        if (EVP_PKEY_keygen(ctx, &pkey) != 1) {
            assign_goto(ret, err, EXCP_ERROR(env, "Can't EVP_PKEY_keygen"));
        }
    }
    else {
        if (!enif_inspect_binary(env, priv_arg, &priv)) {
            assign_goto(ret, err, EXCP_BADARG_N(env, 1, "Invalid private key"));
        }
        pkey = aws_lc_kem_import_private_key(env, nid, &priv, 1, &ret);
        if (pkey == NULL) {
            goto err;
        }
    }

    key_len = public_key_len;
    if ((out_pub = enif_make_new_binary(env, key_len, &public_bin)) == NULL) {
        assign_goto(ret, err, EXCP_ERROR(env, "Can't allocate"));
    }
    if (EVP_PKEY_get_raw_public_key(pkey, out_pub, &key_len) != 1) {
        assign_goto(ret, err, EXCP_ERROR_N(env, 1, "Can't EVP_PKEY_get_raw_public_key"));
    }
    if (key_len != public_key_len) {
        assign_goto(ret, err, EXCP_ERROR(env, "Wrong public key size"));
    }

    key_len = secret_key_len;
    if ((out_priv = enif_make_new_binary(env, key_len, &private_bin)) == NULL) {
        assign_goto(ret, err, EXCP_ERROR(env, "Can't allocate"));
    }
    if (EVP_PKEY_get_raw_private_key(pkey, out_priv, &key_len) != 1) {
        assign_goto(ret, err, EXCP_ERROR_N(env, 1, "Can't EVP_PKEY_get_raw_private_key"));
    }
    if (key_len != secret_key_len) {
        assign_goto(ret, err, EXCP_ERROR(env, "Wrong private key size"));
    }

    ret = enif_make_tuple2(env, public_bin, private_bin);
    goto done;

 err:
 done:
    if (pkey) {
        EVP_PKEY_free(pkey);
    }
    if (ctx) {
        EVP_PKEY_CTX_free(ctx);
    }
    return ret;
}

static ERL_NIF_TERM aws_lc_encapsulate_key(ErlNifEnv* env,
                                           ERL_NIF_TERM alg,
                                           ERL_NIF_TERM public_key)
{
    int nid = aws_lc_kem_nid(alg);
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *peer_pkey = NULL;
    ErlNifBinary peer_bin;
    size_t encaps_len, secret_len;
    unsigned char *encaps_data, *secret_data;
    ERL_NIF_TERM encaps_bin, secret_bin, ret;

    if (nid == NID_undef) {
        assign_goto(ret, err, EXCP_BADARG_N(env, 0, "Bad key type"));
    }
    if (!enif_inspect_binary(env, public_key, &peer_bin)) {
        assign_goto(ret, err, EXCP_BADARG_N(env, 1, "Invalid public key"));
    }

    peer_pkey = EVP_PKEY_kem_new_raw_public_key(nid, peer_bin.data, peer_bin.size);
    if (peer_pkey == NULL) {
        assign_goto(ret, err, EXCP_ERROR_N(env, 1, "Can't create PKEY from raw key"));
    }

    if ((ctx = EVP_PKEY_CTX_new(peer_pkey, NULL)) == NULL) {
        assign_goto(ret, err, EXCP_ERROR(env, "Can't create PKEY_CTX from key"));
    }
    if (EVP_PKEY_encapsulate(ctx, NULL, &encaps_len, NULL, &secret_len) != 1) {
        assign_goto(ret, err, EXCP_ERROR(env, "Can't get encapsulate sizes"));
    }
    encaps_data = enif_make_new_binary(env, encaps_len, &encaps_bin);
    secret_data = enif_make_new_binary(env, secret_len, &secret_bin);
    if (encaps_data == NULL || secret_data == NULL) {
        assign_goto(ret, err, EXCP_ERROR(env, "Can't allocate"));
    }
    if (EVP_PKEY_encapsulate(ctx, encaps_data, &encaps_len,
                             secret_data, &secret_len) != 1) {
        assign_goto(ret, err, EXCP_ERROR(env, "Can't encapsulate"));
    }

    ret = enif_make_tuple2(env, secret_bin, encaps_bin);

 err:
    if (peer_pkey) {
        EVP_PKEY_free(peer_pkey);
    }
    if (ctx) {
        EVP_PKEY_CTX_free(ctx);
    }
    return ret;
}

static ERL_NIF_TERM aws_lc_decapsulate_key(ErlNifEnv* env,
                                           ERL_NIF_TERM alg,
                                           ERL_NIF_TERM private_key,
                                           ERL_NIF_TERM encapsulated)
{
    int nid = aws_lc_kem_nid(alg);
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *my_pkey = NULL;
    ErlNifBinary priv, encaps;
    size_t secret_len;
    unsigned char *secret_data;
    ERL_NIF_TERM secret_bin, ret;

    if (nid == NID_undef) {
        assign_goto(ret, err, EXCP_BADARG_N(env, 0, "Bad key type"));
    }
    if (!enif_inspect_binary(env, private_key, &priv)) {
        assign_goto(ret, err, EXCP_BADARG_N(env, 1, "Invalid private key"));
    }
    if (!enif_inspect_binary(env, encapsulated, &encaps)) {
        assign_goto(ret, err, EXCP_BADARG_N(env, 2, "Invalid encapsulated secret"));
    }

    /*
     * The OTP API receives the raw decapsulation key on every call, so the
     * import also runs the pairwise consistency test. This matches the
     * import-time validation in the OpenSSL backend.
     */
    my_pkey = aws_lc_kem_import_private_key(env, nid, &priv, 1, &ret);
    if (my_pkey == NULL) {
        goto err;
    }

    if ((ctx = EVP_PKEY_CTX_new(my_pkey, NULL)) == NULL) {
        assign_goto(ret, err, EXCP_ERROR(env, "Can't create PKEY_CTX from key"));
    }
    if (EVP_PKEY_decapsulate(ctx, NULL, &secret_len,
                             encaps.data, encaps.size) != 1) {
        assign_goto(ret, err, EXCP_ERROR(env, "Can't get decapsulate size"));
    }
    secret_data = enif_make_new_binary(env, secret_len, &secret_bin);
    if (secret_data == NULL) {
        assign_goto(ret, err, EXCP_ERROR(env, "Can't allocate"));
    }
    if (EVP_PKEY_decapsulate(ctx, secret_data, &secret_len,
                             encaps.data, encaps.size) != 1) {
        assign_goto(ret, err, EXCP_ERROR(env, "Can't decapsulate"));
    }

    ret = secret_bin;

 err:
    if (my_pkey) {
        EVP_PKEY_free(my_pkey);
    }
    if (ctx) {
        EVP_PKEY_CTX_free(ctx);
    }
    return ret;
}
#endif

/* (Type, OthersPublicKey) -> {Secret, EncapSecret}
 */
ERL_NIF_TERM encapsulate_key_nif(ErlNifEnv* env, int argc, const ERL_NIF_TERM argv[])
{
#ifdef HAVE_ML_KEM
# ifdef HAS_AWSLC
    return aws_lc_encapsulate_key(env, argv[0], argv[1]);
# else
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *peer_pkey = NULL;
    size_t encaps_len, secret_len;
    unsigned char *encaps_data, *secret_data;
    ERL_NIF_TERM encaps_bin, secret_bin;
    ERL_NIF_TERM ret;

    if (!get_pkey_from_octet_string(env, argv[0], argv[1], PKEY_PUB,
                                    NULL, &peer_pkey, &ret)) {
        goto err;
    }

    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, peer_pkey, NULL);
    if (!ctx) {
        assign_goto(ret, err, EXCP_ERROR(env, "Can't create PKEY_CTX from key"));
    }

    if (EVP_PKEY_encapsulate_init(ctx, NULL) != 1) {
        ERR_print_errors_fp(stderr);
        assign_goto(ret, err, EXCP_ERROR(env, "Can't encapsulate_init"));
    }
    if (EVP_PKEY_encapsulate(ctx, NULL, &encaps_len, NULL, &secret_len) != 1) {
        assign_goto(ret, err, EXCP_ERROR(env, "Can't get encapsulate sizes"));
    }
    encaps_data = enif_make_new_binary(env, encaps_len, &encaps_bin);
    secret_data = enif_make_new_binary(env, secret_len, &secret_bin);
    if (EVP_PKEY_encapsulate(ctx, encaps_data, &encaps_len, secret_data, &secret_len) != 1) {
        assign_goto(ret, err, EXCP_ERROR(env, "Can't encapsulate"));
    }

    ret = enif_make_tuple2(env, secret_bin, encaps_bin);

err:
    if (peer_pkey) {
        EVP_PKEY_free(peer_pkey);
    }
    if (ctx) {
        EVP_PKEY_CTX_free(ctx);
    }
    return ret;
# endif
#else
    return RAISE_NOTSUP(env);
#endif
}

/* (Type, MyPrivKey, EncapSecret) -> Secret
 */
ERL_NIF_TERM decapsulate_key_nif(ErlNifEnv* env, int argc, const ERL_NIF_TERM argv[])
{
#ifdef HAVE_ML_KEM
# ifdef HAS_AWSLC
    return aws_lc_decapsulate_key(env, argv[0], argv[1], argv[2]);
# else
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *my_pkey = NULL;
    size_t secret_len;
    unsigned char *secret_data;
    ERL_NIF_TERM secret_bin;
    ErlNifBinary encaps;
    ERL_NIF_TERM ret;

    if (!enif_inspect_binary(env, argv[2], &encaps)) {
        assign_goto(ret, err, EXCP_ERROR_N(env, 2, "Invalid encapsulated secret"));
    }
    if (!get_pkey_from_octet_string(env, argv[0], argv[1], PKEY_PRIV,
                                    NULL, &my_pkey, &ret)) {
        goto err;
    }

    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, my_pkey, NULL);
    if (!ctx) {
        assign_goto(ret, err, EXCP_ERROR(env, "Can't create PKEY_CTX from key"));
    }

    if (EVP_PKEY_decapsulate_init(ctx, NULL) != 1) {
        ERR_print_errors_fp(stderr);
        assign_goto(ret, err, EXCP_ERROR(env, "Can't decapsulate_init"));
    }
    if (EVP_PKEY_decapsulate(ctx, NULL, &secret_len, encaps.data, encaps.size) != 1) {
        assign_goto(ret, err, EXCP_ERROR(env, "Can't get encapsulate sizes"));
    }
    secret_data = enif_make_new_binary(env, secret_len, &secret_bin);
    if (EVP_PKEY_decapsulate(ctx, secret_data, &secret_len, encaps.data, encaps.size) != 1) {
        assign_goto(ret, err, EXCP_ERROR(env, "Can't encapsulate"));
    }

    ret = secret_bin;

err:
    if (my_pkey) {
        EVP_PKEY_free(my_pkey);
    }
    if (ctx) {
        EVP_PKEY_CTX_free(ctx);
    }
    return ret;
# endif
#else
    return RAISE_NOTSUP(env);
#endif
}

ERL_NIF_TERM evp_compute_key_nif(ErlNifEnv* env, int argc, const ERL_NIF_TERM argv[])
    /*    (Curve, PeerBin, MyBin) */
{
#ifdef HAVE_EDDH
    ERL_NIF_TERM ret;
    int type;
    EVP_PKEY_CTX *ctx = NULL;
    ErlNifBinary peer_bin, my_bin, key_bin;
    EVP_PKEY *peer_key = NULL, *my_key = NULL;
    size_t max_size;
    int key_bin_alloc = 0;

    ASSERT(argc == 3);

    /* Arg 0, Curve */
    if (argv[0] == atom_x25519)
        type = EVP_PKEY_X25519;
#ifdef HAVE_X448
    else if (argv[0] == atom_x448)
        type = EVP_PKEY_X448;
#endif
    else
        assign_goto(ret, bad_arg, EXCP_BADARG_N(env, 0, "Bad curve"));

    /* Arg 2, MyBin (My private key) */
    if (!enif_inspect_binary(env, argv[2], &my_bin))
        assign_goto(ret, bad_arg, EXCP_BADARG_N(env, 2, "Binary expected"));

    if ((my_key = EVP_PKEY_new_raw_private_key(type, NULL, my_bin.data, my_bin.size)) == NULL)
        assign_goto(ret, err, EXCP_BADARG_N(env, 2, "Not a valid raw private key"));

    if ((ctx = EVP_PKEY_CTX_new(my_key, NULL)) == NULL)
        assign_goto(ret, err, EXCP_ERROR_N(env, 2, "Can't make context"));

    if (EVP_PKEY_derive_init(ctx) != 1)
        assign_goto(ret, err, EXCP_ERROR(env, "Can't EVP_PKEY_derive_init"));

    /* Arg 1, PeerBin (Peer public key) */
    if (!enif_inspect_binary(env, argv[1], &peer_bin))
        assign_goto(ret, bad_arg, EXCP_BADARG_N(env, 1, "Binary expected"));

    if ((peer_key = EVP_PKEY_new_raw_public_key(type, NULL, peer_bin.data, peer_bin.size)) == NULL)
        assign_goto(ret, err, EXCP_BADARG_N(env, 1, "Not a raw public peer key"));

    if (EVP_PKEY_derive_set_peer(ctx, peer_key) != 1)
        assign_goto(ret, err, EXCP_ERROR_N(env, 1, "Can't EVP_PKEY_derive_set_peer"));

    /* Find max size of the common key */
    if (EVP_PKEY_derive(ctx, NULL, &max_size) != 1)
        assign_goto(ret, err, EXCP_ERROR_N(env, 1, "Can't get max size"));

    if (!enif_alloc_binary(max_size, &key_bin))
        assign_goto(ret, err, EXCP_ERROR(env, "Can't allocate"));

    key_bin_alloc = 1;

    /* Derive the common key */
    if (EVP_PKEY_derive(ctx, key_bin.data, &key_bin.size) != 1)
        assign_goto(ret, err, EXCP_ERROR(env, "Can't EVP_PKEY_derive"));

    if (key_bin.size < max_size) {
        if (!enif_realloc_binary(&key_bin, (size_t)key_bin.size))
            assign_goto(ret, err, EXCP_ERROR(env, "Can't shrink binary"));
    }

    ret = enif_make_binary(env, &key_bin);
    key_bin_alloc = 0;
    goto done;

 bad_arg:
 err:
    if (key_bin_alloc)
        enif_release_binary(&key_bin);

 done:
    if (my_key)
        EVP_PKEY_free(my_key);
    if (peer_key)
        EVP_PKEY_free(peer_key);
    if (ctx)
        EVP_PKEY_CTX_free(ctx);

    return ret;

#else
    return EXCP_NOTSUP(env, "EDDH not supported");
#endif
}


ERL_NIF_TERM evp_generate_key_nif(ErlNifEnv* env, int argc, const ERL_NIF_TERM argv[])
/* (Curve) */
{
#if defined(HAVE_EDDH) || defined(HAVE_EDDSA) || defined(HAVE_ML_DSA) || \
    defined(HAVE_ML_KEM) || defined(HAVE_SLH_DSA)
    int type;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    ERL_NIF_TERM ret_pub, ret_prv, ret;
    ErlNifBinary prv_key;
    size_t key_len;
    unsigned char *out_pub = NULL, *out_priv = NULL;
    struct pkey_type_t *pkey_type = get_pkey_type(argv[0]);

# if defined(HAS_AWSLC) && defined(HAVE_ML_KEM)
    if (argv[0] == atom_mlkem512 ||
        argv[0] == atom_mlkem768 ||
        argv[0] == atom_mlkem1024) {
        return aws_lc_kem_generate_key(env, argv[0], argv[1]);
    }
# endif
    if (pkey_type) {
        type = pkey_type->evp_pkey_id;
    }
#ifdef HAVE_X25519
    else if (argv[0] == atom_x25519)
        type = EVP_PKEY_X25519;
#endif
#ifdef HAVE_X448
    else if (argv[0] == atom_x448)
        type = EVP_PKEY_X448;
#endif
#ifdef HAVE_ED25519
    else if (argv[0] == atom_ed25519)
        type = EVP_PKEY_ED25519;
#endif
#ifdef HAVE_ED448
    else if (argv[0] == atom_ed448)
        type = EVP_PKEY_ED448;
#endif
#ifdef HAVE_ML_KEM
# ifndef HAS_AWSLC
    else if (argv[0] == atom_mlkem512) {
        type = NID_ML_KEM_512;
    } else if (argv[0] == atom_mlkem768) {
        type = NID_ML_KEM_768;
    } else if (argv[0] == atom_mlkem1024) {
        type = NID_ML_KEM_1024;
    }
# endif
#endif
    else {
        assign_goto(ret, err, EXCP_BADARG_N(env, 0, "Bad key type"));
    }

    if (argv[1] == atom_undefined) {
        if ((ctx = EVP_PKEY_CTX_new_id(type, NULL)) == NULL)
            assign_goto(ret, err, EXCP_ERROR(env, "Can't make context"));
#ifdef HAS_AWSLC
        if (pkey_type &&
            pkey_type->evp_pkey_id == EVP_PKEY_PQDSA &&
            EVP_PKEY_CTX_pqdsa_set_params(ctx, pkey_type->aws_lc_nid) != 1)
            assign_goto(ret, err, EXCP_ERROR(env, "Can't set PQDSA parameters"));
#endif
        if (EVP_PKEY_keygen_init(ctx) != 1)
            assign_goto(ret, err, EXCP_ERROR(env, "Can't EVP_PKEY_keygen_init"));
        if (EVP_PKEY_keygen(ctx, &pkey) != 1)
            assign_goto(ret, err, EXCP_ERROR(env, "Can't EVP_PKEY_keygen"));
    }
#ifdef HAS_3_0_API
    else if (pkey_type && pkey_type->allow_seed &&
             enif_is_tuple(env, argv[1])) {
        const ERL_NIF_TERM* tpl_array;
        int tpl_arity;
        if (!enif_get_tuple(env, argv[1], &tpl_arity, &tpl_array) ||
            tpl_arity != 2 || tpl_array[0] != atom_seed) {
            assign_goto(ret, err,
                        EXCP_BADARG_N(env, 1, "Expected {seed, Seed}"));
        }
        if (!enif_is_binary(env, tpl_array[1])) {
            assign_goto(ret, err,
                        EXCP_BADARG_N(env, 1, "Seed must be a binary"));
        }
        if (!get_pkey_from_octet_string(env, argv[0], tpl_array[1],
                                        PKEY_PRIV_SEED, pkey_type, &pkey, &ret)) {
            goto err;
        }
    }
#elif defined(HAS_AWSLC) && defined(HAVE_ML_DSA)
    else if (pkey_type && pkey_type->allow_seed &&
             pkey_type->evp_pkey_id == EVP_PKEY_PQDSA &&
             enif_is_tuple(env, argv[1])) {
        const ERL_NIF_TERM* tpl_array;
        int tpl_arity;
        ErlNifBinary seed;
        if (!enif_get_tuple(env, argv[1], &tpl_arity, &tpl_array) ||
            tpl_arity != 2 || tpl_array[0] != atom_seed) {
            assign_goto(ret, err,
                        EXCP_BADARG_N(env, 1, "Expected {seed, Seed}"));
        }
        if (!enif_inspect_binary(env, tpl_array[1], &seed)) {
            assign_goto(ret, err,
                        EXCP_BADARG_N(env, 1, "Seed must be a binary"));
        }
        if (seed.size != 32) {
            assign_goto(ret, err,
                        EXCP_BADARG_N(env, 1, "Invalid seed length"));
        }
        pkey = EVP_PKEY_pqdsa_new_raw_private_key(pkey_type->aws_lc_nid,
                                                  seed.data, seed.size);
        if (pkey == NULL)
            assign_goto(ret, err,
                        EXCP_ERROR_N(env, 1, "Can't create PKEY from raw key"));
    }
#endif
    else {
        if (!enif_inspect_binary(env, argv[1], &prv_key))
            assign_goto(ret, err, EXCP_ERROR_N(env, 1, "Can't get max size"));
#ifdef HAS_AWSLC
        if (pkey_type && pkey_type->evp_pkey_id == EVP_PKEY_PQDSA) {
            /*
             * AWS-LC accepts a 32-byte ML-DSA seed here in addition to an
             * expanded key. Keep this as an AWS-LC-only extension; the
             * signing path validates the {seed, ...} / {expandedkey, ...}
             * tag before importing the key.
             */
            pkey = EVP_PKEY_pqdsa_new_raw_private_key(pkey_type->aws_lc_nid,
                                                      prv_key.data,
                                                      prv_key.size);
            if (pkey == NULL)
                assign_goto(ret, err, EXCP_ERROR_N(env, 1, "Can't create PKEY from raw key"));
        }
        else
#endif
        if ((pkey = EVP_PKEY_new_raw_private_key(type, NULL, prv_key.data, prv_key.size)) == NULL)
            assign_goto(ret, err, EXCP_ERROR_N(env, 1, "Can't EVP_PKEY_new_raw_private_key"));
    }

    if (EVP_PKEY_get_raw_public_key(pkey, NULL, &key_len) != 1)
        assign_goto(ret, err, EXCP_ERROR_N(env, 1, "Can't get max size"));
    if ((out_pub = enif_make_new_binary(env, key_len, &ret_pub)) == NULL)
        assign_goto(ret, err, EXCP_ERROR(env, "Can't allocate"));
    if (EVP_PKEY_get_raw_public_key(pkey, out_pub, &key_len) != 1)
        assign_goto(ret, err, EXCP_ERROR(env, "Can't EVP_PKEY_get_raw_public_key"));

    if (EVP_PKEY_get_raw_private_key(pkey, NULL, &key_len) != 1)
        assign_goto(ret, err, EXCP_ERROR_N(env, 1, "Can't get max size"));
    if ((out_priv = enif_make_new_binary(env, key_len, &ret_prv)) == NULL)
        assign_goto(ret, err, EXCP_ERROR(env, "Can't allocate"));
    if (EVP_PKEY_get_raw_private_key(pkey, out_priv, &key_len) != 1)
        assign_goto(ret, err, EXCP_ERROR(env, "Can't EVP_PKEY_get_raw_private_key"));

    ret = enif_make_tuple2(env, ret_pub, ret_prv);
    goto done;

 err:
 done:
    if (pkey)
        EVP_PKEY_free(pkey);
    if (ctx)
        EVP_PKEY_CTX_free(ctx);
    return ret;

#else
    return EXCP_NOTSUP(env, "EVP key generation not supported");
#endif
}
