pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/bitify.circom";
include "./shared/hasher.circom";
include "./shared/encrypt.circom";

template AcceptVerifier() {
    // Public
    signal input sender;
    signal input recipient;
    signal input commitment;
    signal input nullifierHash;
    signal input encryptedBalance;
    signal input newEncryptedBalance;
    // Private
    signal input amount;
    signal input nullifier;
    signal input balance;
    signal input blinding;
    signal input newBlinding;
    signal input userPrivKey;

    // Range check: balance + amount must not overflow 
    // `amount` is max 126 bits in packed Babyjubjub felt
    signal newBalance;
    newBalance <== balance + amount;
    component overflowCheck = Num2Bits(126);
    overflowCheck.in <== newBalance;

    // Verify commitment
    component commitmentHasher = CommitmentHasher();
    commitmentHasher.sender <== sender;
    commitmentHasher.recipient <== recipient;
    commitmentHasher.amount <== amount;
    commitmentHasher.nullifier <== nullifier;
    commitmentHasher.commitment === commitment;

    // Verify nullifier hash
    component nullifierHashHasher = NullifierHashHasher();
    nullifierHashHasher.nullifier <== nullifier;
    nullifierHashHasher.nullifierHash === nullifierHash;

    // Verify encrypted balance
    component encryptSender = ECDHPackedSelfEncrypt();
    encryptSender.input0 <== balance;
    encryptSender.input1 <== blinding;
    encryptSender.privateKey <== userPrivKey;
    encryptSender.ciphertext === encryptedBalance;

    // Verify new encrypted balance
    component encryptSenderNew = ECDHPackedSelfEncrypt();
    encryptSenderNew.input0 <== newBalance;
    encryptSenderNew.input1 <== newBlinding;
    encryptSenderNew.privateKey <== userPrivKey;
    encryptSenderNew.ciphertext === newEncryptedBalance;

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

component main {public [sender, recipient, commitment, nullifierHash, encryptedBalance, newEncryptedBalance]} = AcceptVerifier();
