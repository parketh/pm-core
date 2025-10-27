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
    signal input ciphertextRecipient;  // Encrypt(nullifier, amount) for recipient
    signal input ciphertextSender;     // Encrypt(nullifier, amount) for sender backup

    // Private inputs
    signal input amount;
    signal input nullifier;
    signal input balance;
    signal input blinding;
    signal input newBlinding;
    signal input senderPrivKey;

    // Range check: amount <= balance (over 126 bits for packed encryption)
    component balanceCheck = LessEqThan(126);
    balanceCheck.in[0] <== amount;
    balanceCheck.in[1] <== balance;
    balanceCheck.out === 1;

    // Check amount is not zero
    component amountNonZero = IsZero();
    amountNonZero.in <== amount;
    amountNonZero.out === 0;

    // Verify send commitment
    component commitmentHasher = CommitmentHasher();
    commitmentHasher.sender <== sender;
    commitmentHasher.recipient <== recipient;
    commitmentHasher.amount <== amount;
    commitmentHasher.nullifier <== nullifier;
    commitmentHasher.commitment === commitment;

    // Verify encrypted balance
    component encryptBalance = ECDHPackedSelfEncrypt();
    encryptBalance.input0 <== blinding;
    encryptBalance.input1 <== balance;
    encryptBalance.privateKey <== senderPrivKey;
    encryptBalance.ciphertext === encryptedBalance;

    // Verify new encrypted balance
    component encryptNewBalance = ECDHPackedSelfEncrypt();
    encryptNewBalance.input0 <== newBlinding;
    encryptNewBalance.input1 <== balance - amount;
    encryptNewBalance.privateKey <== senderPrivKey;
    encryptNewBalance.ciphertext === newEncryptedBalance;

    // Verify ECDH packed encryption for recipient (nullifier, amount, nonce)
    component encryptAmountRecipient = ECDHPackedEncrypt();
    encryptAmountRecipient.recipientPublicKeyX <== receiverPublicKeyX;
    encryptAmountRecipient.recipientPublicKeyY <== receiverPublicKeyY;
    encryptAmountRecipient.input0 <== nullifier;
    encryptAmountRecipient.input1 <== amount;
    encryptAmountRecipient.senderPrivKey <== senderPrivKey;
    encryptAmountRecipient.nonce <== 0;
    encryptAmountRecipient.ciphertext === ciphertextRecipient;

    // Verify ECDH packed encryption for sender backup (nullifier, amount)
    component encryptAmountSender = ECDHPackedSelfEncrypt();
    encryptAmountSender.input0 <== nullifier;
    encryptAmountSender.input1 <== amount;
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
