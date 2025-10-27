pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/bitify.circom";
include "./shared/hasher.circom";
include "./shared/encrypt.circom";

template CancelVerifier() {
    // Public
    signal input sender;
    signal input recipient;
    signal input commitment;
    signal input encryptedBalance;
    signal input newEncryptedBalance;
    signal input newEncryptedSecret;
    // Private
    signal input amount;
    signal input nullifier;
    signal input balance;
    signal input secret;
    signal input newSecret;
    signal input userPrivKey;

    // Range check: balance + amount must not overflow
    signal newBalance;
    newBalance <== balance + amount;
    component overflowCheck = Num2Bits(252);
    overflowCheck.in <== newBalance;

    // Verify commitment
    component commitmentHasher = CommitmentHasher();
    commitmentHasher.sender <== sender;
    commitmentHasher.recipient <== recipient;
    commitmentHasher.amount <== amount;
    commitmentHasher.nullifier <== nullifier;
    commitmentHasher.commitment === commitment;

    // Verify encrypted balance
    component encryptSender = ECDHSelfEncrypt();
    encryptSender.plaintext <== balance;
    encryptSender.key <== secret;
    encryptSender.nonce <== 0;
    encryptSender.ciphertext === encryptedBalance;

    // Verify new encrypted balance
    component encryptSenderNew = ECDHSelfEncrypt();
    encryptSenderNew.plaintext <== newBalance;
    encryptSenderNew.key <== newSecret;
    encryptSenderNew.nonce <== 0;
    encryptSenderNew.ciphertext === newEncryptedBalance;

    // Verify new encrypted secret
    component encryptSenderNewSecret = ECDHSelfEncrypt();
    encryptSenderNewSecret.plaintext <== newSecret;
    encryptSenderNewSecret.key <== userPrivKey;
    encryptSenderNewSecret.nonce <== 1;
    encryptSenderNewSecret.ciphertext === newEncryptedSecret;

    // Add hidden signals to make sure that tampering with inputs will invalidate the snark proof
    // Squares are used to prevent optimizer from removing those constraints
    signal commitmentSquare;
    signal encryptedBalanceSquare;
    signal newEncryptedBalanceSquare;
    commitmentSquare <== commitment * commitment;
    encryptedBalanceSquare <== encryptedBalance * encryptedBalance;
    newEncryptedBalanceSquare <== newEncryptedBalance * newEncryptedBalance;
}

component main {public [sender, recipient, commitment, encryptedBalance, newEncryptedBalance, newEncryptedSecret]} = CancelVerifier();
