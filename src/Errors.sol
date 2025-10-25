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

/// @notice Unregistered recipient
error UnregisteredRecipient();

/// @notice Not admin
error NotAdmin();
