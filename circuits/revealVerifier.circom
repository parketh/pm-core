pragma circom 2.0.0;

include "./shared/hasher.circom";

template RevealVerifier() {
    // Public
    signal input encryptedBalance;
    // Private
    signal input balance;
    signal input blinding;

    // Verify encrypted balance
    component balanceHasher = BalanceHasher();
    balanceHasher.balance <== balance;
    balanceHasher.blinding <== blinding;
    balanceHasher.encryptedBalance === encryptedBalance;
}

component main {public [encryptedBalance]} = RevealVerifier();
