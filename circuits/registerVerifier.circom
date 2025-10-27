pragma circom 2.0.0;

include "./shared/encrypt.circom";
include "../node_modules/circomlib/circuits/babyjub.circom";

template RegisterVerifier() {
    // Public
    signal input encryptedBalance;
    signal input encryptedSecret;
    signal input publicKeyX;
    signal input publicKeyY;
    // Private
    signal input secret;
    signal input privateKey;

    // Verify encrypted balance
    component encryptSender = ECDHSelfEncrypt();
    encryptSender.plaintext <== 0; // starting balance must be zero
    encryptSender.key <== secret;
    encryptSender.nonce <== 0;
    encryptSender.ciphertext === encryptedBalance;

    // Verify encrypted secret
    component encryptSecret = ECDHSelfEncrypt();
    encryptSecret.plaintext <== secret;
    encryptSecret.key <== privateKey;
    encryptSecret.nonce <== 1;
    encryptSecret.ciphertext === encryptedSecret;
    
    // Verify public key
    component derivedPublicKey = BabyPbk();
    derivedPublicKey.in <== privateKey;
    derivedPublicKey.Ax === publicKeyX;
    derivedPublicKey.Ay === publicKeyY;
}

component main {public [encryptedBalance, encryptedSecret, publicKeyX, publicKeyY]} = RegisterVerifier();
