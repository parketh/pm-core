pragma circom 2.0.0;

include "./shared/encrypt.circom";
include "./shared/verify.circom";

template RevealVerifier() {
    // Public
    signal input encryptedBalance;
    signal input balance;
    // Private
    signal input secret;
    signal input privateKey;

    // Verify balance and secret
    component verifyBalance = VerifyBalance();
    verifyBalance.balance <== balance;
    verifyBalance.secret <== secret;
    verifyBalance.privateKey <== privateKey;
    encryptedBalance === verifyBalance.encryptedBalance;
}

component main {public [encryptedBalance, balance]} = RevealVerifier();
