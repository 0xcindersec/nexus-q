/* liboqs side of the interoperability harness (issue #244).
 *
 * Exchanges serialized bytes through files only; secret keys stay on the
 * side that generated them (liboqs expanded format here, seeds on the
 * NEXUS-Q side). Only public keys, ciphertexts, shared secrets, messages
 * and signatures cross between the two programs.
 *
 * Commands mirror the Rust harness:
 *   kem-keygen  <512|768|1024> <pk-file> <sk-file>
 *   kem-encaps  <512|768|1024> <pk-file> <ct-file> <ss-file>
 *   kem-decaps  <512|768|1024> <sk-file> <ct-file> <ss-file>
 *   sig-keygen  <44|65|87> <pk-file> <sk-file>
 *   sig-sign    <44|65|87> <sk-file> <msg-file> <sig-file>
 *   sig-verify  <44|65|87> <pk-file> <msg-file> <sig-file>  (exit 1 = invalid)
 */
#include <oqs/oqs.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(2); }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) { fclose(f); exit(2); }
    uint8_t *buf = malloc(n > 0 ? (size_t)n : 1);
    if (!buf) { fclose(f); exit(2); }
    if (n > 0 && fread(buf, 1, (size_t)n, f) != (size_t)n) { fclose(f); exit(2); }
    fclose(f);
    *len = (size_t)n;
    return buf;
}

static void write_file(const char *path, const uint8_t *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) { perror(path); exit(2); }
    if (len > 0 && fwrite(buf, 1, len, f) != len) { fclose(f); exit(2); }
    fclose(f);
}

static const char *kem_name(const char *set) {
    if (!strcmp(set, "512")) return "ML-KEM-512";
    if (!strcmp(set, "768")) return "ML-KEM-768";
    if (!strcmp(set, "1024")) return "ML-KEM-1024";
    return NULL;
}

static const char *sig_name(const char *set) {
    if (!strcmp(set, "44")) return "ML-DSA-44";
    if (!strcmp(set, "65")) return "ML-DSA-65";
    if (!strcmp(set, "87")) return "ML-DSA-87";
    return NULL;
}

static int kem_cmd(const char *cmd, const char *set, char **argv) {
    const char *name = kem_name(set);
    OQS_KEM *k = name ? OQS_KEM_new(name) : NULL;
    if (!k) { fprintf(stderr, "unknown KEM %s\n", set); return 2; }
    int rc = 2;
    if (!strcmp(cmd, "kem-keygen")) {
        uint8_t *pk = malloc(k->length_public_key);
        uint8_t *sk = malloc(k->length_secret_key);
        if (pk && sk && OQS_KEM_keypair(k, pk, sk) == OQS_SUCCESS) {
            write_file(argv[3], pk, k->length_public_key);
            write_file(argv[4], sk, k->length_secret_key);
            rc = 0;
        }
        free(pk); free(sk);
    } else if (!strcmp(cmd, "kem-encaps")) {
        size_t pk_len;
        uint8_t *pk = read_file(argv[3], &pk_len);
        uint8_t *ct = malloc(k->length_ciphertext);
        uint8_t *ss = malloc(k->length_shared_secret);
        if (pk_len == k->length_public_key && ct && ss &&
            OQS_KEM_encaps(k, ct, ss, pk) == OQS_SUCCESS) {
            write_file(argv[4], ct, k->length_ciphertext);
            write_file(argv[5], ss, k->length_shared_secret);
            rc = 0;
        }
        free(pk); free(ct); free(ss);
    } else if (!strcmp(cmd, "kem-decaps")) {
        size_t sk_len, ct_len;
        uint8_t *sk = read_file(argv[3], &sk_len);
        uint8_t *ct = read_file(argv[4], &ct_len);
        uint8_t *ss = malloc(k->length_shared_secret);
        if (sk_len == k->length_secret_key && ct_len == k->length_ciphertext && ss &&
            OQS_KEM_decaps(k, ss, ct, sk) == OQS_SUCCESS) {
            write_file(argv[5], ss, k->length_shared_secret);
            rc = 0;
        }
        free(sk); free(ct); free(ss);
    }
    OQS_KEM_free(k);
    return rc;
}

static int sig_cmd(const char *cmd, const char *set, char **argv) {
    const char *name = sig_name(set);
    OQS_SIG *s = name ? OQS_SIG_new(name) : NULL;
    if (!s) { fprintf(stderr, "unknown SIG %s\n", set); return 2; }
    int rc = 2;
    if (!strcmp(cmd, "sig-keygen")) {
        uint8_t *pk = malloc(s->length_public_key);
        uint8_t *sk = malloc(s->length_secret_key);
        if (pk && sk && OQS_SIG_keypair(s, pk, sk) == OQS_SUCCESS) {
            write_file(argv[3], pk, s->length_public_key);
            write_file(argv[4], sk, s->length_secret_key);
            rc = 0;
        }
        free(pk); free(sk);
    } else if (!strcmp(cmd, "sig-sign")) {
        size_t sk_len, msg_len;
        uint8_t *sk = read_file(argv[3], &sk_len);
        uint8_t *msg = read_file(argv[4], &msg_len);
        uint8_t *sig = malloc(s->length_signature);
        size_t sig_len = 0;
        if (sk_len == s->length_secret_key && sig &&
            OQS_SIG_sign(s, sig, &sig_len, msg, msg_len, sk) == OQS_SUCCESS) {
            write_file(argv[5], sig, sig_len);
            rc = 0;
        }
        free(sk); free(msg); free(sig);
    } else if (!strcmp(cmd, "sig-verify")) {
        size_t pk_len, msg_len, sig_len;
        uint8_t *pk = read_file(argv[3], &pk_len);
        uint8_t *msg = read_file(argv[4], &msg_len);
        uint8_t *sig = read_file(argv[5], &sig_len);
        if (pk_len == s->length_public_key && sig_len == s->length_signature) {
            rc = OQS_SIG_verify(s, msg, msg_len, sig, sig_len, pk) == OQS_SUCCESS ? 0 : 1;
        }
        free(pk); free(msg); free(sig);
    }
    OQS_SIG_free(s);
    return rc;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: see file header\n");
        return 2;
    }
    OQS_init();
    int rc;
    if (!strncmp(argv[1], "kem-", 4)) {
        rc = kem_cmd(argv[1], argv[2], argv);
    } else if (!strncmp(argv[1], "sig-", 4)) {
        rc = sig_cmd(argv[1], argv[2], argv);
    } else {
        rc = 2;
    }
    OQS_destroy();
    return rc;
}
