pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/bitify.circom";
include "./shared/hasher.circom";

template UnwrapVerifier() {
    // Public
    signal input encryptedBalance;
    signal input amount;
    signal input newEncryptedBalance;
    // Private
    signal input balance;
    signal input blinding;
    signal input newBlinding;

    // Range check: amount <= balance (over 126 bits for packed encryption)
    component amountCheck = LessEqThan(126);
    amountCheck.in[0] <== amount;
    amountCheck.in[1] <== balance;
    amountCheck.out === 1;

    // Verify encrypted balance
    component balanceHasher = BalanceHasher();
    balanceHasher.balance <== balance;
    balanceHasher.blinding <== blinding;
    balanceHasher.encryptedBalance === encryptedBalance;

    // Verify new encrypted balance
    component newBalanceHasher = BalanceHasher();
    newBalanceHasher.balance <== balance - amount;
    newBalanceHasher.blinding <== newBlinding;
    newBalanceHasher.encryptedBalance === newEncryptedBalance;

    // Add hidden signals to make sure that tampering with recipient or fee will invalidate the snark proof
    // Most likely it is not required, but it's better to stay on the safe side and it only takes 2 constraints
    // Squares are used to prevent optimizer from removing those constraints
    signal amountSquare;
    signal encryptedBalanceSquare;
    signal newEncryptedBalanceSquare;
    amountSquare <== amount * amount;
    encryptedBalanceSquare <== encryptedBalance * encryptedBalance;
    newEncryptedBalanceSquare <== newEncryptedBalance * newEncryptedBalance;
}

component main {public [encryptedBalance, amount, newEncryptedBalance]} = UnwrapVerifier();
