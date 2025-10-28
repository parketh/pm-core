pragma circom 2.0.0;

include "./shared/encrypt.circom";
include "./shared/verify.circom";
include "../node_modules/circomlib/circuits/babyjub.circom";

template RegisterVerifier() {
    // Public
    signal input encryptedBalance;
    signal input encryptedSecret;
    signal input publicKeyX;
    signal input publicKeyY;
    // Private
    signal input secret;
    signal input privateKey;
    
    // Verify balance and secret
    component verifyBalance = VerifyBalance();
    verifyBalance.balance <== 0;
    verifyBalance.secret <== secret;
    verifyBalance.privateKey <== privateKey;
    encryptedBalance === verifyBalance.encryptedBalance;
    encryptedSecret === verifyBalance.encryptedSecret;

    // Verify public key
    component derivedPublicKey = BabyPbk();
    derivedPublicKey.in <== privateKey;
    derivedPublicKey.Ax === publicKeyX;
    derivedPublicKey.Ay === publicKeyY;
}

component main {public [encryptedBalance, encryptedSecret, publicKeyX, publicKeyY]} = RegisterVerifier();
