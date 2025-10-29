pragma circom 2.0.0;

include "./encrypt.circom";

template VerifyBalance() {
    signal input balance;
    signal input secret;
    signal input privateKey;
    signal output encryptedBalance;
    signal output encryptedSecret;

    // Pack balance and secret
    component packBalance = Pack();
    packBalance.input0 <== balance;
    packBalance.input1 <== secret;

    // Verify encrypted balance
    component encryptBalance = SelfEncrypt();
    encryptBalance.plaintext <== packBalance.packed;
    encryptBalance.key <== secret;
    encryptedBalance <== encryptBalance.ciphertext;

    // Verify encrypted secret
    component encryptSecret = SelfEncrypt();
    encryptSecret.plaintext <== secret;
    encryptSecret.key <== privateKey;
    encryptedSecret <== encryptSecret.ciphertext;
}

template VerifyAmount() {
    signal input amount;
    signal input nullifier;
    signal input senderPrivKey;
    signal input receiverPublicKeyX;
    signal input receiverPublicKeyY;
    signal output encryptedAmount;
    signal output encryptedNullifier;

    // Pack amount and nullifier
    component packAmount = Pack();
    packAmount.input0 <== amount;
    packAmount.input1 <== nullifier;

    // Verify ECDH packed encryption for recipient

    // Encrypt(amount||nullifier, nullifier)
    component encryptAmount = SelfEncrypt();
    encryptAmount.plaintext <== packAmount.packed;
    encryptAmount.key <== nullifier;
    encryptedAmount <== encryptAmount.ciphertext;

    // Encrypt(nullifier, senderPrivKey)
    component encryptNullifier = ECDHEncrypt();
    encryptNullifier.recipientPublicKeyX <== receiverPublicKeyX;
    encryptNullifier.recipientPublicKeyY <== receiverPublicKeyY;
    encryptNullifier.plaintext <== nullifier;
    encryptNullifier.senderPrivKey <== senderPrivKey;
    encryptedNullifier <== encryptNullifier.ciphertext;
}