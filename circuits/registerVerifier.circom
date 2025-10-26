pragma circom 2.0.0;

include "./shared/encrypt.circom";
include "./shared/hasher.circom";
include "../node_modules/circomlib/circuits/babyjub.circom";

template RegisterVerifier() {
    // Public
    signal input encryptedBalance;
    signal input encryptedBlinding;
    signal input publicKeyX;
    signal input publicKeyY;
    // Private
    signal input blinding;
    signal input privateKey;

    // Verify encrypted balance
    component balanceHasher = BalanceHasher();
    balanceHasher.balance <== 0; // starting balance must be zero
    balanceHasher.blinding <== blinding;
    balanceHasher.encryptedBalance === encryptedBalance;

    // Verify encrypted blinding
    component encryptBlinding = ECDHSelfEncrypt();
    encryptBlinding.plaintext <== blinding;
    encryptBlinding.privateKey <== privateKey;
    encryptBlinding.ciphertext === encryptedBlinding;

    // Verify public key
    component derivedPublicKey = BabyPbk();
    derivedPublicKey.in <== privateKey;
    derivedPublicKey.Ax === publicKeyX;
    derivedPublicKey.Ay === publicKeyY;
}

component main {public [encryptedBalance, encryptedBlinding, publicKeyX, publicKeyY]} = RegisterVerifier();
