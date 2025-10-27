pragma circom 2.0.0;

include "./shared/encrypt.circom";

template RevealToVerifier() {
    // Public inputs
    signal input encryptedBalance; // user's original encrypted balance
    signal input viewerPublicKeyX;
    signal input viewerPublicKeyY;
    signal input reencryptedBalance; // balance reencrypted for viewer
    signal input reencryptedSecret; // secret reencrypted for viewer

    // Private inputs
    signal input balance;
    signal input secret;
    signal input privateKey;

    // Verify user balance
    component encryptSender = ECDHSelfEncrypt();
    encryptSender.plaintext <== balance;
    encryptSender.key <== secret;
    encryptSender.nonce <== 0;
    encryptSender.ciphertext === encryptedBalance;

    // Verify reencryption for viewer using ECDH
    // Encrypt(balance, secret)
    component encryptBalance = ECDHSelfEncrypt();
    encryptBalance.plaintext <== balance;
    encryptBalance.key <== secret;
    encryptBalance.nonce <== 1;
    encryptBalance.ciphertext === reencryptedBalance;

    // Encrypt(secret, privateKey)
    component encryptSecret = ECDHEncrypt();
    encryptSecret.recipientPublicKeyX <== viewerPublicKeyX;
    encryptSecret.recipientPublicKeyY <== viewerPublicKeyY;
    encryptSecret.plaintext <== secret;
    encryptSecret.senderPrivKey <== privateKey;
    encryptSecret.nonce <== 1;
    encryptSecret.ciphertext === reencryptedSecret;
}

component main {public [encryptedBalance, viewerPublicKeyX, viewerPublicKeyY, reencryptedBalance, reencryptedSecret]} = RevealToVerifier();
