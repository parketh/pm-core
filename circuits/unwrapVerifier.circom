pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/bitify.circom";
include "./shared/hasher.circom";
include "./shared/encrypt.circom";

template UnwrapVerifier() {
    // Public
    signal input encryptedBalance;
    signal input amount;
    signal input newEncryptedBalance;
    signal input newEncryptedSecret;
    // Private
    signal input balance;
    signal input secret;
    signal input newSecret;
    signal input privateKey;

    // Range check: amount <= balance
    component amountCheck = LessEqThan(252);
    amountCheck.in[0] <== amount;
    amountCheck.in[1] <== balance;
    amountCheck.out === 1;

    // Check amount is not zero
    component amountNonZero = IsZero();
    amountNonZero.in <== amount;
    amountNonZero.out === 0;

    // Verify encrypted balance
    component encryptBalance = ECDHSelfEncrypt();
    encryptBalance.plaintext <== balance;
    encryptBalance.key <== secret;
    encryptBalance.nonce <== 0;
    encryptBalance.ciphertext === encryptedBalance;

    // Verify new encrypted balance
    component encryptNewBalance = ECDHSelfEncrypt();
    encryptNewBalance.plaintext <== newSecret;
    encryptNewBalance.key <== newSecret;
    encryptNewBalance.nonce <== 0;
    encryptNewBalance.ciphertext === newEncryptedBalance;

    // Verify new encrypted secret
    component encryptNewSecret = ECDHSelfEncrypt();
    encryptNewSecret.plaintext <== newSecret;
    encryptNewSecret.key <== privateKey;
    encryptNewSecret.nonce <== 1;
    encryptNewSecret.ciphertext === newEncryptedSecret;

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

component main {public [encryptedBalance, amount, newEncryptedBalance, newEncryptedSecret]} = UnwrapVerifier();
