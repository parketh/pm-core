pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/comparators.circom";
include "./shared/hasher.circom";
include "./shared/encrypt.circom";

template SendVerifier() {
    // Public inputs
    signal input sender;
    signal input recipient;
    signal input commitment;
    signal input encryptedBalance;
    signal input newEncryptedBalance;
    signal input receiverPublicKeyX;
    signal input receiverPublicKeyY;
    signal input ciphertextRecipient;  // Encrypt(amount, nullifier, recipientPubKey) for recipient
    signal input senderPublicKeyX;
    signal input senderPublicKeyY;
    signal input ciphertextSender;     // Encrypt(amount, nullifier, senderPubKey) for sender backup
    signal input newEncryptedBlinding; // Encrypt(newBlinding) for sender backup

    // Private inputs
    signal input amount;
    signal input nullifier;
    signal input balance;
    signal input blinding;
    signal input newBlinding;
    signal input senderPrivKey;

    // Range check: amount <= balance (over 126 bits for packed encryption)
    component amountCheck = LessEqThan(126);
    amountCheck.in[0] <== amount;
    amountCheck.in[1] <== balance;
    amountCheck.out === 1;

    // Verify send commitment
    component commitmentHasher = CommitmentHasher();
    commitmentHasher.sender <== sender;
    commitmentHasher.recipient <== recipient;
    commitmentHasher.amount <== amount;
    commitmentHasher.nullifier <== nullifier;
    commitmentHasher.commitment === commitment;

    // Verify encrypted balance
    component balanceHasher = BalanceHasher();
    balanceHasher.balance <== balance;
    balanceHasher.blinding <== blinding;
    balanceHasher.encryptedBalance === encryptedBalance;

    // Verify new encrypted balance
    component newBalanceHasher = BalanceHasher();
    newBalanceHasher.balance <== balance - amount;
    newBalanceHasher.blinding <== newBlinding;
    newBalanceHasher.encryptedBalance === newEncryptedBalance;

    // Verify ECDH packed encryption for recipient (amount, nullifier)
    component encryptRecipient = ECDHPackedEncrypt();
    encryptRecipient.recipientPublicKeyX <== receiverPublicKeyX;
    encryptRecipient.recipientPublicKeyY <== receiverPublicKeyY;
    encryptRecipient.input0 <== amount;
    encryptRecipient.input1 <== nullifier;
    encryptRecipient.senderPrivKey <== senderPrivKey;
    encryptRecipient.nonce <== 0;
    encryptRecipient.ciphertext === ciphertextRecipient;

    // Verify ECDH packed encryption for sender backup (amount, nullifier)
    component encryptSender = ECDHPackedEncrypt();
    encryptSender.recipientPublicKeyX <== senderPublicKeyX;
    encryptSender.recipientPublicKeyY <== senderPublicKeyY;
    encryptSender.input0 <== amount;
    encryptSender.input1 <== nullifier;
    encryptSender.senderPrivKey <== senderPrivKey;
    encryptSender.nonce <== 1;
    encryptSender.ciphertext === ciphertextSender;

    // Verify ECDH encryption for sender backup (newBlinding)
    component encryptBlinding = ECDHEncrypt();
    encryptBlinding.recipientPublicKeyX <== senderPublicKeyX;
    encryptBlinding.recipientPublicKeyY <== senderPublicKeyY;
    encryptBlinding.plaintext <== newBlinding;
    encryptBlinding.senderPrivKey <== senderPrivKey;
    encryptBlinding.nonce <== 2;
    encryptBlinding.ciphertext === newEncryptedBlinding;

    // Add hidden signals to make sure that tampering with inputs will invalidate the snark proof
    // Squares are used to prevent optimizer from removing those constraints
    signal commitmentSquare;
    signal encryptedBalanceSquare;
    signal newEncryptedBalanceSquare;
    commitmentSquare <== commitment * commitment;
    encryptedBalanceSquare <== encryptedBalance * encryptedBalance;
    newEncryptedBalanceSquare <== newEncryptedBalance * newEncryptedBalance;
}

component main {public [sender, recipient, commitment, encryptedBalance, newEncryptedBalance, receiverPublicKeyX, receiverPublicKeyY, ciphertextRecipient, senderPublicKeyX, senderPublicKeyY, ciphertextSender, newEncryptedBlinding]} = SendVerifier();
