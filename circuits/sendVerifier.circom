pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/comparators.circom";
include "./shared/hasher.circom";
include "./shared/encrypt.circom";

template SendVerifier() {
    // Public inputs
    signal input sender;
    signal input recipient;
    signal input commitment;
    signal input encryptedBalance;
    signal input newEncryptedBalance;
    signal input newEncryptedSecret;
    signal input receiverPublicKeyX;
    signal input receiverPublicKeyY;
    signal input encryptedAmount;
    signal input encryptedNullifier;

    // Private inputs
    signal input amount;
    signal input nullifier;
    signal input balance;
    signal input secret;
    signal input newSecret;
    signal input senderPrivKey;

    // Range check: amount <= balance
    component balanceCheck = LessEqThan(252);
    balanceCheck.in[0] <== amount;
    balanceCheck.in[1] <== balance;
    balanceCheck.out === 1;

    // Check amount is not zero
    component amountNonZero = IsZero();
    amountNonZero.in <== amount;
    amountNonZero.out === 0;

    // Verify send commitment
    component commitmentHasher = CommitmentHasher();
    commitmentHasher.sender <== sender;
    commitmentHasher.recipient <== recipient;
    commitmentHasher.amount <== amount;
    commitmentHasher.nullifier <== nullifier;
    commitmentHasher.commitment === commitment;

    // Verify encrypted balance
    component encryptBalance = ECDHSelfEncrypt();
    encryptBalance.plaintext <== balance;
    encryptBalance.key <== secret;
    encryptBalance.nonce <== 0;
    encryptBalance.ciphertext === encryptedBalance;

    // Verify new encrypted balance
    component encryptNewBalance = ECDHSelfEncrypt();
    encryptNewBalance.plaintext <== balance - amount;
    encryptNewBalance.key <== newSecret;
    encryptNewBalance.nonce <== 0;
    encryptNewBalance.ciphertext === newEncryptedBalance;

    // Verify new encrypted secret
    component encryptNewSecret = ECDHSelfEncrypt();
    encryptNewSecret.plaintext <== newSecret;
    encryptNewSecret.key <== senderPrivKey;
    encryptNewSecret.nonce <== 1;
    encryptNewSecret.ciphertext === newEncryptedSecret;

    // Verify ECDH packed encryption for recipient
    // Encrypt(amount, nullifier)
    component encryptAmount = ECDHSelfEncrypt();
    encryptAmount.plaintext <== amount;
    encryptAmount.key <== nullifier;
    encryptAmount.nonce <== 0;
    encryptAmount.ciphertext === encryptedAmount;
    // Encrypt(nullifier, senderPrivKey)
    component encryptNullifier = ECDHEncrypt();
    encryptNullifier.recipientPublicKeyX <== receiverPublicKeyX;
    encryptNullifier.recipientPublicKeyY <== receiverPublicKeyY;
    encryptNullifier.plaintext <== nullifier;
    encryptNullifier.senderPrivKey <== senderPrivKey;
    encryptNullifier.nonce <== 1;
    encryptNullifier.ciphertext === encryptedNullifier;

    // Add hidden signals to make sure that tampering with inputs will invalidate the snark proof
    // Squares are used to prevent optimizer from removing those constraints
    signal commitmentSquare;
    signal encryptedBalanceSquare;
    signal newEncryptedBalanceSquare;
    signal receiverPublicKeyXSquare;
    signal receiverPublicKeyYSquare;
    commitmentSquare <== commitment * commitment;
    encryptedBalanceSquare <== encryptedBalance * encryptedBalance;
    newEncryptedBalanceSquare <== newEncryptedBalance * newEncryptedBalance;
    receiverPublicKeyXSquare <== receiverPublicKeyX * receiverPublicKeyX;
    receiverPublicKeyYSquare <== receiverPublicKeyY * receiverPublicKeyY;
}

component main {public [sender, recipient, commitment, encryptedBalance, newEncryptedBalance, newEncryptedSecret, receiverPublicKeyX, receiverPublicKeyY, encryptedAmount, encryptedNullifier]} = SendVerifier();
