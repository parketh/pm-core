// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Missing admin
error MissingAdmin();

/// @notice Missing public key
error MissingPublicKey();

/// @notice Duplicate commitment
error DuplicateCommitment();

/// @notice Sender already has a pending send request to recipient
error ExistingSendRequest();

/// @notice Invalid SNARK proof
error InvalidProof();

/// @notice User already registered
error AlreadyRegistered();

/// @notice No pending commitment
error NoPendingCommitment();

/// @notice Unregistered user
error UnregisteredUser(address user);

/// @notice Amount is zero
error AmountZero();

/// @notice Amount transferred not equal to specified amount
error WrongAmountTransferred(uint256 actual, uint256 expected);

/// @notice ETH transfer received for a withdraw
error EthReceivedForWithdraw();

/// @notice Withdraw failed
error WithdrawFailed();

/// @notice Fee payment failed
error FeePaymentFailed();

/// @notice ETH transfer received for a ERC20 tx
error EthTransferred();

/// @notice Not admin
error NotAdmin();

/// @notice Recipient is sender
error RecipientIsSender();

/// @notice Invalid fee
error InvalidFee();

/// @notice Fee is unchanged
error FeeUnchanged();
