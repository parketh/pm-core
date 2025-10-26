pragma circom 2.0.0;

include "./shared/hasher.circom";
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
    // random private key for ECDH (r) for randomness when encrypting plaintext balance
    signal input ephemeralPrivKey; 

    // Verify user balance
    // Prove: encryptedBalance = Hash(balance, blinding)
    component balanceHasher = BalanceHasher();
    balanceHasher.balance <== balance;
    balanceHasher.blinding <== blinding;
    balanceHasher.encryptedBalance === encryptedBalance;

    // Verify reencryption for viewer using ECDH
    component encryption = ECDHEncrypt();
    encryption.recipientPublicKeyX <== viewerPublicKeyX;
    encryption.recipientPublicKeyY <== viewerPublicKeyY;
    encryption.plaintext <== balance;
    encryption.senderPrivKey <== ephemeralPrivKey;  // Use ephemeral key for fresh randomness
    encryption.nonce <== 0;  // Nonce = 0 for balance encryption

    // Verify the reencrypted balance matches the computed ciphertext
    encryption.ciphertext === reencryptedBalance;
}

component main {public [encryptedBalance, viewerPublicKeyX, viewerPublicKeyY, reencryptedBalance]} = RevealToVerifier();
