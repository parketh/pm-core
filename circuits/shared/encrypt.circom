pragma circom 2.0.0;

include "../../node_modules/circomlib/circuits/escalarmulany.circom";
include "../../node_modules/circomlib/circuits/bitify.circom";
include "../../node_modules/circomlib/circuits/poseidon.circom";
include "../../node_modules/circomlib/circuits/comparators.circom";

/**
 * ECDH encryption
 *
 * Encryption (sender encrypts to recipient):
 * 1. Compute shared secret: S = senderPrivKey * recipientPublicKey
 * 2. Derive keystream: k = Poseidon(S.x, S.y, nonce)
 * 3. Encrypt: ciphertext = plaintext + k (mod field)
 *
 * Decryption (recipient decrypts):
 * 1. Compute same shared secret: S = recipientPrivKey * senderPublicKey
 * 2. Derive same keystream: k = Poseidon(S.x, S.y, nonce)
 * 3. Decrypt: plaintext = ciphertext - k (mod field)
 */

template ECDHEncrypt() {
    // Public inputs
    signal input recipientPublicKeyX;
    signal input recipientPublicKeyY;
    signal input nonce;
    // Private inputs
    signal input plaintext;
    signal input senderPrivKey;
    // Output
    signal output ciphertext;

    // Range check: ensure plaintext fits in babyjubjub field
    component rangeCheck = Num2Bits(253);
    rangeCheck.in <== plaintext;

    // Convert sender private key to binary representation (253 bits for BabyJubJub)
    component senderBits = Num2Bits(253);
    senderBits.in <== senderPrivKey;

    // ECDH: Compute shared secret S = senderPrivKey * recipientPublicKey
    component sharedSecret = EscalarMulAny(253);
    sharedSecret.p[0] <== recipientPublicKeyX;
    sharedSecret.p[1] <== recipientPublicKeyY;
    for (var i = 0; i < 253; i++) {
        sharedSecret.e[i] <== senderBits.out[i];
    }

    // Derive keystream from shared secret with nonce
    // keystream = Poseidon(sharedSecret.x, sharedSecret.y, nonce)
    component keyDerivation = Poseidon(3);
    keyDerivation.inputs[0] <== sharedSecret.out[0];
    keyDerivation.inputs[1] <== sharedSecret.out[1];
    keyDerivation.inputs[2] <== nonce;

    // Encrypt: ciphertext = plaintext + keystream (mod field)
    ciphertext <== plaintext + keyDerivation.out;
}

template ECDHSelfEncrypt() {
    signal input plaintext;
    signal input key;
    signal input nonce;
    signal output ciphertext;

    // Range check: ensure plaintext fits in babyjubjub field
    component rangeCheck = Num2Bits(253);
    rangeCheck.in <== plaintext;

    // Derive deterministic encryption key
    component keyDerivation = Poseidon(2);
    keyDerivation.inputs[0] <== key;
    keyDerivation.inputs[1] <== nonce;

    // Encrypt: ciphertext = plaintext + keystream (mod field)
    ciphertext <== plaintext + keyDerivation.out;
}