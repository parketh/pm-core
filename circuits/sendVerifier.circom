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
    signal input ciphertextRecipient;  // Encrypt(amount, nullifier) for recipient
    signal input ciphertextSender;     // Encrypt(amount, nullifier) for sender backup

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
    component encryptBalance = ECDHPackedSelfEncrypt();
    encryptBalance.input0 <== balance;
    encryptBalance.input1 <== blinding;
    encryptBalance.privateKey <== senderPrivKey;
    encryptBalance.ciphertext === encryptedBalance;

    // Verify new encrypted balance
    component encryptNewBalance = ECDHPackedSelfEncrypt();
    encryptNewBalance.input0 <== balance - amount;
    encryptNewBalance.input1 <== newBlinding;
    encryptNewBalance.privateKey <== senderPrivKey;
    encryptNewBalance.ciphertext === newEncryptedBalance;

    // Verify ECDH packed encryption for recipient (amount, nullifier)
    component encryptAmountRecipient = ECDHPackedEncrypt();
    encryptAmountRecipient.recipientPublicKeyX <== receiverPublicKeyX;
    encryptAmountRecipient.recipientPublicKeyY <== receiverPublicKeyY;
    encryptAmountRecipient.input0 <== amount;
    encryptAmountRecipient.input1 <== nullifier;
    encryptAmountRecipient.senderPrivKey <== senderPrivKey;
    encryptAmountRecipient.nonce <== 0;
    encryptAmountRecipient.ciphertext === ciphertextRecipient;

    // Verify ECDH packed encryption for sender backup (amount, nullifier)
    component encryptAmountSender = ECDHPackedSelfEncrypt();
    encryptAmountSender.input0 <== amount;
    encryptAmountSender.input1 <== nullifier;
    encryptAmountSender.privateKey <== senderPrivKey;
    encryptAmountSender.ciphertext === ciphertextSender;

    // Add hidden signals to make sure that tampering with inputs will invalidate the snark proof
    // Squares are used to prevent optimizer from removing those constraints
    signal commitmentSquare;
    signal encryptedBalanceSquare;
    signal newEncryptedBalanceSquare;
    commitmentSquare <== commitment * commitment;
    encryptedBalanceSquare <== encryptedBalance * encryptedBalance;
    newEncryptedBalanceSquare <== newEncryptedBalance * newEncryptedBalance;
}

component main {public [sender, recipient, commitment, encryptedBalance, newEncryptedBalance, receiverPublicKeyX, receiverPublicKeyY, ciphertextRecipient, ciphertextSender]} = SendVerifier();
