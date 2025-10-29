pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/comparators.circom";
include "./shared/hasher.circom";
include "./shared/encrypt.circom";
include "./shared/verify.circom";

template SendVerifier() {
    // Public inputs
    signal input sender;
    signal input recipient;
    signal input commitment;
    signal input encryptedBalance;
    signal input newEncryptedBalance;
    signal input newEncryptedSecret;
    signal input receiverPublicKeyX;
    signal input receiverPublicKeyY;
    signal input encryptedAmount;
    signal input encryptedNullifier;

    // Private inputs
    signal input amount;
    signal input nullifier;
    signal input balance;
    signal input secret;
    signal input newSecret;
    signal input senderPrivKey;

    // Range check: amount <= balance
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

    // Verify balance
    component verifyBalance = VerifyBalance();
    verifyBalance.balance <== balance;
    verifyBalance.secret <== secret;
    verifyBalance.privateKey <== senderPrivKey;
    encryptedBalance === verifyBalance.encryptedBalance;

    // Verify new balance and secret
    component verifyNewBalance = VerifyBalance();
    verifyNewBalance.balance <== balance - amount;
    verifyNewBalance.secret <== newSecret;
    verifyNewBalance.privateKey <== senderPrivKey;
    newEncryptedBalance === verifyNewBalance.encryptedBalance;
    newEncryptedSecret === verifyNewBalance.encryptedSecret;

    // Verify amount and nullifier
    component verifyAmount = VerifyAmount();
    verifyAmount.amount <== amount;
    verifyAmount.nullifier <== nullifier;
    verifyAmount.senderPrivKey <== senderPrivKey;
    verifyAmount.receiverPublicKeyX <== receiverPublicKeyX;
    verifyAmount.receiverPublicKeyY <== receiverPublicKeyY;
    encryptedAmount === verifyAmount.encryptedAmount;
    encryptedNullifier === verifyAmount.encryptedNullifier;

    // Add hidden signals to make sure that tampering with inputs will invalidate the snark proof
    // Squares are used to prevent optimizer from removing those constraints
    signal commitmentSquare;
    signal encryptedBalanceSquare;
    signal newEncryptedBalanceSquare;
    signal receiverPublicKeyXSquare;
    signal receiverPublicKeyYSquare;
    commitmentSquare <== commitment * commitment;
    encryptedBalanceSquare <== encryptedBalance * encryptedBalance;
    newEncryptedBalanceSquare <== newEncryptedBalance * newEncryptedBalance;
    receiverPublicKeyXSquare <== receiverPublicKeyX * receiverPublicKeyX;
    receiverPublicKeyYSquare <== receiverPublicKeyY * receiverPublicKeyY;
}

component main {public [sender, recipient, commitment, encryptedBalance, newEncryptedBalance, newEncryptedSecret, receiverPublicKeyX, receiverPublicKeyY, encryptedAmount, encryptedNullifier]} = SendVerifier();
