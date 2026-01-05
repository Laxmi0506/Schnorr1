#include <stdio.h>
#include <assert.h>
#include <string.h>

#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>

#include "examples_util.h"   // for fill_random(), print_hex()

int main(void) {
    /* Message */
    unsigned char msg[] = "Hello Schnorr";
    unsigned char msg_hash[32];

    /* Keys and signature */
    unsigned char seckey[32];
    unsigned char aux_rand[32];
    unsigned char pubkey32[32];
    unsigned char sig[64];

    secp256k1_keypair keypair;
    secp256k1_xonly_pubkey pubkey;

    /* Context */
    secp256k1_context *ctx =
        secp256k1_context_create(SECP256K1_CONTEXT_NONE);

    /* ---------------- Key Generation ---------------- */
    while (1) {
        fill_random(seckey, 32);
        if (secp256k1_keypair_create(ctx, &keypair, seckey))
            break;
    }

    secp256k1_keypair_xonly_pub(ctx, &pubkey, NULL, &keypair);
    secp256k1_xonly_pubkey_serialize(ctx, pubkey32, &pubkey);

    /* ---------------- Hash Message ---------------- */
    secp256k1_tagged_sha256(
        ctx,
        msg_hash,
        (unsigned char *)"example",
        strlen("example"),
        msg,
        strlen((char *)msg)
    );

    /* ---------------- Sign ---------------- */
    fill_random(aux_rand, 32);
    secp256k1_schnorrsig_sign32(
        ctx,
        sig,
        msg_hash,
        &keypair,
        aux_rand
    );

    /* ---------------- Verify ---------------- */
    int valid = secp256k1_schnorrsig_verify(
        ctx,
        sig,
        msg_hash,
        32,
        &pubkey
    );

    /* ---------------- Output ---------------- */
    printf("Signature valid: %s\n", valid ? "YES" : "NO");
    printf("Secret key: ");  print_hex(seckey, 32);
    printf("Public key: ");  print_hex(pubkey32, 32);
    printf("Signature: ");   print_hex(sig, 64);

    secp256k1_context_destroy(ctx);
    return 0;
}
int main(void) {
    printf("Schnorr test program\n");
    return 0;
}
