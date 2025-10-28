pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/bitify.circom";
include "./shared/hasher.circom";
include "./shared/encrypt.circom";
include "./shared/verify.circom";

template AcceptVerifier() {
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
    component overflowCheck = Num2Bits(126);
    overflowCheck.in <== newBalance;

    // Verify commitment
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
    verifyBalance.privateKey <== userPrivKey;
    encryptedBalance === verifyBalance.encryptedBalance;

    // Verify new balance and secret
    component verifyNewBalance = VerifyBalance();
    verifyNewBalance.balance <== newBalance;
    verifyNewBalance.secret <== newSecret;
    verifyNewBalance.privateKey <== userPrivKey;
    newEncryptedBalance === verifyNewBalance.encryptedBalance;
    newEncryptedSecret === verifyNewBalance.encryptedSecret;

    // Add hidden signals to make sure that tampering with recipient or fee will invalidate the snark proof
    // Most likely it is not required, but it's better to stay on the safe side and it only takes 2 constraints
    // Squares are used to prevent optimizer from removing those constraints
    signal commitmentSquare;
    signal encryptedBalanceSquare;
    signal newEncryptedBalanceSquare;
    commitmentSquare <== commitment * commitment;
    encryptedBalanceSquare <== encryptedBalance * encryptedBalance;
    newEncryptedBalanceSquare <== newEncryptedBalance * newEncryptedBalance;
}

component main {public [sender, recipient, commitment, encryptedBalance, newEncryptedBalance, newEncryptedSecret]} = AcceptVerifier();
