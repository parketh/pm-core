pragma circom 2.0.0;

include "./shared/encrypt.circom";
include "./shared/verify.circom";

template RevealVerifier() {
    // Public
    signal input encryptedBalance;
    signal input encryptedSecret;
    // Private
    signal input balance;
    signal input secret;
    signal input privateKey;

    // Verify balance and secret
    component verifyBalance = VerifyBalance();
    verifyBalance.balance <== balance;
    verifyBalance.secret <== secret;
    verifyBalance.privateKey <== privateKey;
    encryptedBalance === verifyBalance.encryptedBalance;
    encryptedSecret === verifyBalance.encryptedSecret;
}

component main {public [encryptedBalance, encryptedSecret]} = RevealVerifier();
