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

/**
 * ECDH packed encryption
 *
 * Encryption (sender encrypts to recipient):
 * 1. Pack values: packed = input0 * 2^126 + input1 (input1 provides randomness)
 * 2. Compute shared secret: S = senderPrivKey * recipientPublicKey
 * 3. Derive keystream: k = Poseidon(S.x, S.y, nonce)
 * 4. Encrypt: ciphertext = packed + k (mod field)
 *
 * Decryption (recipient decrypts):
 * 1. Compute same shared secret: S = recipientPrivKey * senderPublicKey
 * 2. Derive same keystream: k = Poseidon(S.x, S.y, nonce)
 * 3. Decrypt: packed = ciphertext - k (mod field)
 * 4. Unpack: input0 = packed / 2^126, input1 = packed % 2^126
 */

template ECDHPackedEncrypt() {
    // Public inputs
    signal input recipientPublicKeyX;
    signal input recipientPublicKeyY;
    signal input nonce;
    signal output ciphertext;

    // Private inputs
    signal input input0;
    signal input input1;
    signal input senderPrivKey;

    // Pack the two values into one field element
    signal plaintext;
    component pack = Pack();
    pack.input0 <== input0;
    pack.input1 <== input1;
    plaintext <== pack.packed;

    // Pass to ECDHEncrypt
    component encrypt = ECDHEncrypt();
    encrypt.recipientPublicKeyX <== recipientPublicKeyX;
    encrypt.recipientPublicKeyY <== recipientPublicKeyY;
    encrypt.nonce <== nonce;
    encrypt.plaintext <== plaintext;
    encrypt.senderPrivKey <== senderPrivKey;
    ciphertext <== encrypt.ciphertext;
}

/**
 * ECDH self encryption
 *
 * Encryption (sender encrypts for own backup):
 * 1. Derive symmetric key: k = Poseidon(senderPrivKey)
 * 2. Encrypt: ciphertext = plaintext + k (mod field)
 */

template ECDHSelfEncrypt() {
    // Public inputs
    signal output ciphertext;

    // Private inputs
    signal input plaintext;
    signal input senderPrivKey;

    // Range check: ensure plaintext fits in babyjubjub field
    component rangeCheck = Num2Bits(253);
    rangeCheck.in <== plaintext;

    // Derive deterministic encryption key
    component keyDerivation = Poseidon(1);
    keyDerivation.inputs[0] <== senderPrivKey;

    // Encrypt: ciphertext = plaintext + keystream (mod field)
    ciphertext <== plaintext + keyDerivation.out;
}

/** 
 * ECDH packed self encryption
 *
 * Encryption (sender encrypts for own backup):
 * 1. Pack values: packed = input0 * 2^126 + input1 (input1 provides randomness)
 * 2. Derive symmetric key: k = Poseidon(senderPrivKey)
 * 3. Encrypt: ciphertext = packed + k (mod field)
 */

template ECDHPackedSelfEncrypt() {
    // Public inputs
    signal input input0;
    signal input input1;
    // Private inputs
    signal input senderPrivKey;
    // Output
    signal output ciphertext;

    // Pack the two values into one field element
    signal plaintext;
    component pack = Pack();
    pack.input0 <== input0;
    pack.input1 <== input1;
    plaintext <== pack.packed;

    // Pass to ECDHSelfEncrypt
    component encrypt = ECDHSelfEncrypt();
    encrypt.plaintext <== plaintext;
    encrypt.senderPrivKey <== senderPrivKey;
    ciphertext <== encrypt.ciphertext;
}

/**
 * Pack two 126-bit values into one field element
 *
 * packed = input0 * 2^126 + input1
 */

template Pack() {
    signal input input0;
    signal input input1;
    signal output packed;

    // Range check: ensure input0 fits in 126 bits
    component rangeCheck1 = Num2Bits(126);
    rangeCheck1.in <== input0;

    // Range check: ensure input1 fits in 126 bits
    component rangeCheck2 = Num2Bits(126);
    rangeCheck2.in <== input1;

    packed <== input0 * (1 << 126) + input1;
}