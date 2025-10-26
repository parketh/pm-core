pragma circom 2.0.0;

include "./shared/encrypt.circom";

template RevealVerifier() {
    // Public
    signal input encryptedBalance;
    // Private
    signal input balance;
    signal input blinding;
    signal input privateKey;

    // Verify encrypted balance
    component encryptSender = ECDHPackedSelfEncrypt();
    encryptSender.input0 <== blinding;
    encryptSender.input1 <== balance;
    encryptSender.privateKey <== privateKey;
    encryptSender.ciphertext === encryptedBalance;
}

component main {public [encryptedBalance]} = RevealVerifier();
