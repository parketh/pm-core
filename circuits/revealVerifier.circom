pragma circom 2.0.0;

include "./shared/encrypt.circom";

template RevealVerifier() {
    // Public
    signal input encryptedBalance;
    signal input encryptedSecret;
    // Private
    signal input balance;
    signal input secret;
    signal input privateKey;

    // Verify encrypted balance
    component encryptBalance = ECDHSelfEncrypt();
    encryptBalance.plaintext <== balance;
    encryptBalance.key <== secret;
    encryptBalance.nonce <== 0;
    encryptBalance.ciphertext === encryptedBalance;

    // Verify encrypted secret
    component encryptSecret = ECDHSelfEncrypt();
    encryptSecret.plaintext <== secret;
    encryptSecret.key <== privateKey;
    encryptSecret.nonce <== 1;
    encryptSecret.ciphertext === encryptedSecret;
}

component main {public [encryptedBalance, encryptedSecret]} = RevealVerifier();
