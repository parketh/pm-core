pragma circom 2.0.0;

include "./shared/hasher.circom";

template RegisterVerifier() {
    // Public
    signal input encryptedBalance;
    // Private
    signal input blinding;

    // Verify encrypted balance
    component balanceHasher = BalanceHasher();
    balanceHasher.balance <== 0; // starting balance must be zero
    balanceHasher.blinding <== blinding;
    balanceHasher.encryptedBalance === encryptedBalance;
}

component main {public [encryptedBalance]} = RegisterVerifier();
