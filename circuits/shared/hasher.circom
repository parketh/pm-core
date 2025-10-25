pragma circom 2.0.0;

include "../../node_modules/circomlib/circuits/poseidon.circom";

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

// Computes Poseidon(nullifier)
template NullifierHashHasher() {
    signal input nullifier;
    signal output nullifierHash;

    component nullifierHasher = Poseidon(1);
    nullifierHasher.inputs[0] <== nullifier;
    nullifierHash <== nullifierHasher.out;
}