pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/comparators.circom";

// Computes Poseidon(sender, recipient, amount, nullifier)
template CommitmentHasher() {
    signal input sender;
    signal input recipient;
    signal input amount;
    signal input nullifier;
    signal output commitment;

    component commitmentHasher = Poseidon(4);

    commitmentHasher.inputs[0] <== sender;
    commitmentHasher.inputs[1] <== recipient;
    commitmentHasher.inputs[2] <== amount;
    commitmentHasher.inputs[3] <== nullifier;

    commitment <== commitmentHasher.out;
}

// Computes Poseidon(balance, blinding)
template BalanceHasher() {
    signal input balance;
    signal input blinding;
    signal output encryptedBalance;

    component balanceHasher = Poseidon(2);
    balanceHasher.inputs[0] <== balance;
    balanceHasher.inputs[1] <== blinding;

    encryptedBalance <== balanceHasher.out;
}

template Send() {
    // Public
    signal input sender;
    signal input recipient;
    signal input commitment;
    signal input encryptedBalance;
    signal input newEncryptedBalance;
    // Private
    signal input amount;
    signal input nullifier;
    signal input balance;
    signal input blinding;
    signal input newBlinding;

    // Range check (over 252 bits for BabyJubJub)
    component amountCheck = LessEqThan(252);
    amountCheck.in[0] <== amount;
    amountCheck.in[1] <== balance;
    amountCheck.out === 1;

    // Verify send commitment
    component commitmentHasher = CommitmentHasher();
    commitmentHasher.sender <== sender;
    commitmentHasher.recipient <== recipient;
    commitmentHasher.amount <== amount;
    commitmentHasher.nullifier <== nullifier;
    commitmentHasher.commitment === commitment;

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
    signal commitmentSquare;
    signal encryptedBalanceSquare;
    signal newEncryptedBalanceSquare;
    commitmentSquare <== commitment * commitment;
    encryptedBalanceSquare <== encryptedBalance * encryptedBalance;
    newEncryptedBalanceSquare <== newEncryptedBalance * newEncryptedBalance;
}

component main {public [sender, recipient, commitment, encryptedBalance, newEncryptedBalance]} = Send();
