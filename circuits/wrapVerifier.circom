pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/bitify.circom";
include "./shared/encrypt.circom";

template WrapVerifier() {
    // Public
    signal input encryptedBalance;
    signal input amount;
    signal input newEncryptedBalance;
    // Private
    signal input balance;
    signal input blinding;
    signal input newBlinding;
    signal input privateKey;

    // Range check: balance + amount must not overflow (126 bits for packed encryption)
    signal newBalance;
    newBalance <== balance + amount;
    component overflowCheck = Num2Bits(126);
    overflowCheck.in <== newBalance;

    // Verify encrypted balance
    component encryptBalance = ECDHPackedSelfEncrypt();
    encryptBalance.input0 <== balance;
    encryptBalance.input1 <== blinding;
    encryptBalance.privateKey <== privateKey;
    encryptBalance.ciphertext === encryptedBalance;

    // Verify new encrypted balance
    component encryptNewBalance = ECDHPackedSelfEncrypt();
    encryptNewBalance.input0 <== balance + amount;
    encryptNewBalance.input1 <== newBlinding;
    encryptNewBalance.privateKey <== privateKey;
    encryptNewBalance.ciphertext === newEncryptedBalance;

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

component main {public [encryptedBalance, amount, newEncryptedBalance]} = WrapVerifier();
