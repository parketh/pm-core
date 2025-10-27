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
    signal input newEncryptedSecret;
    // Private
    signal input amount;
    signal input nullifier;
    signal input balance;
    signal input secret;
    signal input newSecret;
    signal input userPrivKey;

    // Range check: balance + amount must not overflow 
    signal newBalance;
    newBalance <== balance + amount;
    component overflowCheck = Num2Bits(252);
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
    component encryptBalance = ECDHSelfEncrypt();
    encryptBalance.plaintext <== balance;
    encryptBalance.key <== secret;
    encryptBalance.nonce <== 0;
    encryptBalance.ciphertext === encryptedBalance;

    // Verify new encrypted balance
    component encryptNewBalance = ECDHSelfEncrypt();
    encryptNewBalance.plaintext <== newBalance;
    encryptNewBalance.key <== newSecret;
    encryptNewBalance.nonce <== 0;
    encryptNewBalance.ciphertext === newEncryptedBalance;

    // Verify new encrypted secret
    component encryptNewSecret = ECDHSelfEncrypt();
    encryptNewSecret.plaintext <== newSecret;
    encryptNewSecret.key <== userPrivKey;
    encryptNewSecret.nonce <== 1;
    encryptNewSecret.ciphertext === newEncryptedSecret;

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

component main {public [sender, recipient, commitment, nullifierHash, encryptedBalance, newEncryptedBalance, newEncryptedSecret]} = AcceptVerifier();
