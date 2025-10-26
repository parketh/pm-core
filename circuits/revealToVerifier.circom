pragma circom 2.0.0;

include "./shared/encrypt.circom";

template RevealToVerifier() {
    // Public inputs
    signal input encryptedBalance; // user's original encrypted balance
    signal input viewerPublicKeyX;
    signal input viewerPublicKeyY;
    signal input reencryptedBalance; // balance reencrypted for viewer

    // Private inputs
    signal input balance;
    signal input blinding;
    signal input privateKey;

    // Verify user balance
    component encryptSender = ECDHPackedSelfEncrypt();
    encryptSender.input0 <== balance;
    encryptSender.input1 <== blinding;
    encryptSender.privateKey <== privateKey;
    encryptSender.ciphertext === encryptedBalance;

    // Verify reencryption for viewer using ECDH
    component encryption = ECDHEncrypt();
    encryption.recipientPublicKeyX <== viewerPublicKeyX;
    encryption.recipientPublicKeyY <== viewerPublicKeyY;
    encryption.plaintext <== balance;
    encryption.senderPrivKey <== privateKey;
    encryption.nonce <== 0;  // Nonce = 0 for balance encryption

    // Verify the reencrypted balance matches the computed ciphertext
    encryption.ciphertext === reencryptedBalance;
}

component main {public [encryptedBalance, viewerPublicKeyX, viewerPublicKeyY, reencryptedBalance]} = RevealToVerifier();
