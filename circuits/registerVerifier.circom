pragma circom 2.0.0;

include "./shared/encrypt.circom";
include "../node_modules/circomlib/circuits/babyjub.circom";

template RegisterVerifier() {
    // Public
    signal input encryptedBalance;
    signal input publicKeyX;
    signal input publicKeyY;
    // Private
    signal input blinding;
    signal input privateKey;

    // Verify encrypted balance
    component encryptSender = ECDHPackedSelfEncrypt();
    encryptSender.input0 <== 0; // starting balance must be zero
    encryptSender.input1 <== blinding;
    encryptSender.privateKey <== privateKey;
    encryptSender.ciphertext === encryptedBalance;
    
    // Verify public key
    component derivedPublicKey = BabyPbk();
    derivedPublicKey.in <== privateKey;
    derivedPublicKey.Ax === publicKeyX;
    derivedPublicKey.Ay === publicKeyY;
}

component main {public [encryptedBalance, publicKeyX, publicKeyY]} = RegisterVerifier();
