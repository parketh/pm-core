pragma circom 2.0.0;

include "./shared/hasher.circom";
include "../node_modules/circomlib/circuits/escalarmulany.circom";
include "../node_modules/circomlib/circuits/bitify.circom";
include "../node_modules/circomlib/circuits/poseidon.circom";

template RevealToVerifier() {
    // Public inputs
    signal input encryptedBalance; // user's original encrypted balance
    signal input viewerPublicKeyX;
    signal input viewerPublicKeyY;
    signal input reencryptedBalance; // balance reencrypted for viewer

    // Private inputs
    signal input balance;
    signal input blinding;
    // random private key for ECDH (r) for randomness when encrypting plaintext balance
    signal input ephemeralPrivKey; 

    // Verify user balance
    // Prove: encryptedBalance = Hash(balance, blinding)
    component balanceHasher = BalanceHasher();
    balanceHasher.balance <== balance;
    balanceHasher.blinding <== blinding;
    balanceHasher.encryptedBalance === encryptedBalance;

    // Verify reencryption for viewer
    // Convert ephemeral private key to binary representation (253 bits for BabyJubJub)
    component ephemeralBits = Num2Bits(253);
    ephemeralBits.in <== ephemeralPrivKey;

    // ECDH: Compute shared secret S = ephemeralPrivKey * viewerPublicKey
    component sharedSecret = EscalarMulAny(253);
    sharedSecret.p[0] <== viewerPublicKeyX;
    sharedSecret.p[1] <== viewerPublicKeyY;
    for (var i = 0; i < 253; i++) {
        sharedSecret.e[i] <== ephemeralBits.out[i];
    }

    // Derive symmetric encryption key from shared secret
    // encryptionKey = Poseidon(sharedSecret.x, sharedSecret.y)
    component keyDerivation = Poseidon(2);
    keyDerivation.inputs[0] <== sharedSecret.out[0];
    keyDerivation.inputs[1] <== sharedSecret.out[1];

    // Encrypt the balance using derived key
    // ciphertext = Poseidon(balance, encryptionKey)
    component encryption = Poseidon(2);
    encryption.inputs[0] <== balance;
    encryption.inputs[1] <== keyDerivation.out;

    // Verify the reencrypted balance matches
    encryption.out === reencryptedBalance;
}

component main {public [encryptedBalance, viewerPublicKeyX, viewerPublicKeyY, reencryptedBalance]} = RevealToVerifier();
