// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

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
error UnregisteredUser();

/// @notice Not admin
error NotAdmin();

/// @notice Amount is zero
error AmountZero();

/// @notice Amount is low causing fees to be zero
error FeeZero();
