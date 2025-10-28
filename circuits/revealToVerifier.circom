pragma circom 2.0.0;

include "./shared/encrypt.circom";
include "./shared/verify.circom";

template RevealToVerifier() {
    // Public inputs
    signal input encryptedBalance; // user's original encrypted balance
    signal input viewerPublicKeyX;
    signal input viewerPublicKeyY;
    signal input reencryptedSecret; // secret reencrypted for viewer

    // Private inputs
    signal input balance;
    signal input secret;
    signal input privateKey;

    // Verify user balance
    component verifyBalance = VerifyBalance();
    verifyBalance.balance <== balance;
    verifyBalance.secret <== secret;
    verifyBalance.privateKey <== privateKey;
    encryptedBalance === verifyBalance.encryptedBalance;

    // Verify reencrypted secret for viewer using ECDH
    component encryptSecret = ECDHEncrypt();
    encryptSecret.recipientPublicKeyX <== viewerPublicKeyX;
    encryptSecret.recipientPublicKeyY <== viewerPublicKeyY;
    encryptSecret.plaintext <== secret;
    encryptSecret.senderPrivKey <== privateKey;
    encryptSecret.ciphertext === reencryptedSecret;
}

component main {public [encryptedBalance, viewerPublicKeyX, viewerPublicKeyY, reencryptedSecret]} = RevealToVerifier();
