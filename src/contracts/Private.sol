// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { ReentrancyGuard } from '@openzeppelin/contracts/utils/ReentrancyGuard.sol';
import {
  ISenderVerifier,
  IRecipientVerifier,
  IRevealVerifier,
  IRevealToVerifier,
  IBurnVerifier
} from '../interfaces/IVerifier.sol';
import {
  DuplicateCommitment,
  ExistingSendRequest,
  InvalidProof,
  AlreadyRegistered,
  UnregisteredRecipient,
  NoPendingCommitment,
  NotAdmin
} from '../Errors.sol';

abstract contract Private is ReentrancyGuard {
  ///////////////////////////
  // CONSTANTS
  ///////////////////////////

  address public immutable ADMIN;
  bytes32 public immutable ADMIN_PUBLIC_KEY;
  ISenderVerifier public immutable SENDER_VERIFIER;
  IRecipientVerifier public immutable RECIPIENT_VERIFIER;
  IRevealVerifier public immutable REVEAL_VERIFIER;
  IRevealToVerifier public immutable REVEAL_TO_VERIFIER;
  IBurnVerifier public immutable BURN_VERIFIER;

  ///////////////////////////
  // STATE
  ///////////////////////////

  /// encrypted account balances
  /// Poseidon hash of (balance, blinding)
  mapping(address => bytes32) public encryptedBalances;
  /// send commitments
  mapping(bytes32 => bool) public commitments;
  /// mapping of (sender, recipient) -> commitment
  /// where commitment = Poseidon(sender, recipient, amount, nullifier)
  mapping(address => mapping(address => bytes32)) public pendingCommitments;
  /// spent nullifier hashes (to prevent double spend)
  mapping(bytes32 => bool) public nullifierHashes;
  /// registered encryption public keys
  mapping(address => bytes32) public publicKeys;

  ///////////////////////////
  // TYPES
  ///////////////////////////

  struct SendParams {
    /// recipient address
    address recipient;
    /// Poseidon hash of (sender, recipient, amount, nullifier)
    bytes32 commitment;
    /// use admin fallback for sharing encrypted data (must be enabled if recipient unregistered)
    bool useAdminFallback;
    /// encrypt(amount, nullifier) using sender's public key
    bytes encryptedDataSender;
    /// encrypt(amount, nullifier) using recipient's public key
    /// or admin public key as fallback if recipient is unregistered
    bytes encryptedDataRecipient;
    /// new encrypted balance
    bytes32 newEncryptedBalance;
    /// new blinding encrypted using sender's public key
    bytes32 newEncryptedBlinding;
  }

  struct AcceptParams {
    /// sender address
    address sender;
    /// Poseidon hash of nullifier
    bytes32 nullifierHash;
    /// new encrypted balance
    bytes32 newEncryptedBalance;
    /// new blinding encrypted using sender's public key
    bytes32 newEncryptedBlinding;
  }

  struct CancelParams {
    /// recipient address
    address recipient;
    /// new encrypted balance
    bytes32 newEncryptedBalance;
    /// new blinding encrypted using sender's public key
    bytes32 newEncryptedBlinding;
  }

  struct MintParams {
    /// recipient address
    address recipient;
    /// Poseidon hash of (sender, recipient, amount, nullifier)
    bytes32 commitment;
    /// encrypt(amount, nullifier) using sender's public key
    bytes encryptedDataSender;
    /// encrypt(amount, nullifier) using recipient's public key
    bytes encryptedDataRecipient;
  }

  struct BurnParams {
    /// sender address
    address sender;
    /// Poseidon hash of nullifier
    bytes32 nullifierHash;
  }

  struct Proof {
    uint256[2] pA;
    uint256[2][2] pB;
    uint256[2] pC;
  }

  ///////////////////////////
  // EVENTS
  ///////////////////////////

  event Register(address indexed user, bytes32 publicKey);
  event Send(address indexed sender, address indexed recipient, bytes32 commitment);
  event ShareData(
    address indexed sender,
    address indexed recipient,
    bool useAdminFallback,
    bytes encryptedDataSender,
    bytes encryptedDataRecipient
  );
  event Accept(address indexed sender, address indexed recipient, bytes32 commitment);
  event Cancel(address indexed sender, address indexed recipient, bytes32 commitment);
  event Backup(address indexed user, bytes32 newEncryptedBlinding);
  event Reveal(address indexed user, uint256 amount);
  event RevealTo(address indexed user, address indexed viewer, bytes32 encryptedBalance);
  event Mint(address indexed user, bytes32 commitment);
  event Burn(address indexed user, bytes32 commitment);

  ///////////////////////////
  // MODIFIERS
  ///////////////////////////

  modifier onlyAdmin() {
    _onlyAdmin();
    _;
  }

  function _onlyAdmin() internal view {
    if (msg.sender != ADMIN) {
      revert NotAdmin();
    }
  }

  ///////////////////////////
  // METHODS
  ///////////////////////////

  /// @notice Constructor
  /// @param _admin admin address
  /// @param _adminPublicKey admin public key used for data sharing if recipient is unregistered
  /// @param _senderVerifier SNARK contract for verifying sends
  /// @param _recipientVerifier SNARK contract for verifying accepts
  /// @param _revealVerifier SNARK contract for public verifiable balance reveals
  /// @param _revealToVerifier SNARK contract for permissioned verifiable balance reveals
  /// @param _burnVerifier SNARK contract for accepting burn requests
  constructor(
    address _admin,
    bytes32 _adminPublicKey,
    ISenderVerifier _senderVerifier,
    IRecipientVerifier _recipientVerifier,
    IRevealVerifier _revealVerifier,
    IRevealToVerifier _revealToVerifier,
    IBurnVerifier _burnVerifier
  ) {
    ADMIN = _admin;
    ADMIN_PUBLIC_KEY = _adminPublicKey;
    SENDER_VERIFIER = _senderVerifier;
    RECIPIENT_VERIFIER = _recipientVerifier;
    REVEAL_VERIFIER = _revealVerifier;
    REVEAL_TO_VERIFIER = _revealToVerifier;
    BURN_VERIFIER = _burnVerifier;
  }

  /// @notice Register a user
  /// @param publicKey public key of the user
  function register(bytes32 publicKey) external {
    // check user not yet registered
    if (publicKeys[msg.sender] != bytes32(0)) {
      revert AlreadyRegistered();
    }

    publicKeys[msg.sender] = publicKey;

    emit Register(msg.sender, publicKey);
  }

  /// @notice Send funds to a recipient
  /// @notice Funds must be accepted by the recipient to be released and remain in escrow before
  /// @param params send params
  /// @param proof SNARK proof of account ownership
  function send(SendParams calldata params, Proof calldata proof) external payable nonReentrant {
    // prevent duplicate commitments
    if (commitments[params.commitment]) {
      revert DuplicateCommitment();
    }

    // limit to one pending send request per recipient
    // sender should cancel existing and replace with new request if needed
    if (pendingCommitments[msg.sender][params.recipient] != bytes32(0)) {
      revert ExistingSendRequest();
    }

    // check recipient is registered
    if (!params.useAdminFallback && publicKeys[params.recipient] == bytes32(0)) {
      revert UnregisteredRecipient();
    }

    // verify proof
    if (
      !SENDER_VERIFIER.verifyProof(
        proof.pA,
        proof.pB,
        proof.pC,
        [
          uint256(uint160(address(msg.sender))),
          uint256(uint160(address(params.recipient))),
          uint256(params.commitment),
          uint256(encryptedBalances[msg.sender]),
          uint256(params.newEncryptedBalance)
        ]
      )
    ) {
      revert InvalidProof();
    }

    // state updates
    encryptedBalances[msg.sender] = params.newEncryptedBalance;
    pendingCommitments[msg.sender][params.recipient] = params.commitment;
    commitments[params.commitment] = true;

    // emit events
    emit Send(msg.sender, params.recipient, params.commitment);
    emit ShareData(
      msg.sender,
      params.recipient,
      params.useAdminFallback,
      params.encryptedDataRecipient,
      params.encryptedDataSender
    );
    emit Backup(msg.sender, params.newEncryptedBlinding);
  }

  /// @notice Accept a send request
  /// @param params accept params
  /// @param proof SNARK proof of account ownership
  function accept(
    AcceptParams calldata params,
    Proof calldata proof
  ) external payable nonReentrant {
    // check pending commitment exists
    bytes32 pendingCommitment = pendingCommitments[params.sender][msg.sender];
    if (pendingCommitment == bytes32(0)) {
      revert NoPendingCommitment();
    }

    // verify proof
    if (
      !RECIPIENT_VERIFIER.verifyProof(
        proof.pA,
        proof.pB,
        proof.pC,
        [
          // account ownership
          uint256(encryptedBalances[msg.sender]),
          uint256(params.newEncryptedBalance),
          // transfer secret data
          uint256(pendingCommitment),
          uint256(params.nullifierHash)
        ]
      )
    ) {
      revert InvalidProof();
    }

    // state updates
    nullifierHashes[params.nullifierHash] = true;
    pendingCommitments[params.sender][msg.sender] = bytes32(0);
    encryptedBalances[msg.sender] = params.newEncryptedBalance;

    // emit events
    emit Accept(params.sender, msg.sender, params.nullifierHash);
    emit Backup(msg.sender, params.newEncryptedBlinding);
  }

  /// @notice Cancel a pending send request
  /// @param params cancel params
  /// @param proof SNARK proof of account ownership
  function cancel(CancelParams calldata params, Proof calldata proof) external nonReentrant {
    // check pending commitment exists
    bytes32 pendingCommitment = pendingCommitments[msg.sender][params.recipient];
    if (pendingCommitment == bytes32(0)) {
      revert NoPendingCommitment();
    }

    // verify proof
    if (
      !SENDER_VERIFIER.verifyProof(
        proof.pA,
        proof.pB,
        proof.pC,
        [
          uint256(uint160(address(msg.sender))),
          uint256(uint160(address(params.recipient))),
          uint256(pendingCommitment),
          uint256(encryptedBalances[msg.sender]),
          uint256(params.newEncryptedBalance)
        ]
      )
    ) {
      revert InvalidProof();
    }

    // state updates
    pendingCommitments[msg.sender][params.recipient] = bytes32(0);
    encryptedBalances[msg.sender] = params.newEncryptedBalance;

    // emit events
    emit Cancel(msg.sender, params.recipient, pendingCommitment);
    emit Backup(msg.sender, params.newEncryptedBlinding);
  }

  function reveal(uint256 balance, Proof calldata proof) external nonReentrant {
    bytes32 encryptedBalance = encryptedBalances[msg.sender];

    // verify proof
    if (
      !REVEAL_VERIFIER.verifyProof(
        proof.pA,
        proof.pB,
        proof.pC,
        [uint256(encryptedBalance), balance]
      )
    ) {
      revert InvalidProof();
    }

    emit Reveal(msg.sender, balance);
  }

  /// @notice Reveal a balance to a viewer
  /// @param viewer viewer address
  /// @param reencryptedBalance balance reencrypted using viewer's public key
  /// @param proof SNARK proof of account ownership + balance reencryption
  function revealTo(
    address viewer,
    bytes32 reencryptedBalance,
    Proof calldata proof
  ) external nonReentrant {
    // check viewer is registered
    bytes32 viewerPublicKey = publicKeys[viewer];
    if (viewerPublicKey == bytes32(0)) {
      revert UnregisteredRecipient();
    }

    // verify proof
    bytes32 encryptedBalance = encryptedBalances[msg.sender];
    if (
      !REVEAL_TO_VERIFIER.verifyProof(
        proof.pA,
        proof.pB,
        proof.pC,
        [
          // account ownership
          uint256(encryptedBalance),
          // balance reencryption
          uint256(viewerPublicKey),
          uint256(reencryptedBalance)
        ]
      )
    ) {
      revert InvalidProof();
    }

    emit RevealTo(msg.sender, viewer, reencryptedBalance);
  }

  /// @notice Mint funds to an account
  /// @notice Can only be called by admin
  /// @param params mint params
  function mint(MintParams calldata params) external onlyAdmin nonReentrant {
    // prevent duplicate commitments
    if (commitments[params.commitment]) {
      revert DuplicateCommitment();
    }

    // limit to one pending send request per recipient
    // sender should cancel existing and replace with new request if needed
    if (pendingCommitments[msg.sender][params.recipient] != bytes32(0)) {
      revert ExistingSendRequest();
    }

    // check recipient is registered
    if (publicKeys[params.recipient] == bytes32(0)) {
      revert UnregisteredRecipient();
    }

    // state updates
    pendingCommitments[msg.sender][params.recipient] = params.commitment;
    commitments[params.commitment] = true;

    // emit events
    emit Mint(params.recipient, params.commitment);
    emit ShareData(
      msg.sender,
      params.recipient,
      false,
      params.encryptedDataRecipient,
      params.encryptedDataSender
    );
  }

  /// @notice Burn funds from an account
  /// @notice Can only be called by admin
  /// @param params burn params
  function burn(BurnParams calldata params, Proof calldata proof) external onlyAdmin nonReentrant {
    // check pending commitment exists
    bytes32 pendingCommitment = pendingCommitments[params.sender][ADMIN];
    if (pendingCommitment == bytes32(0)) {
      revert NoPendingCommitment();
    }

    // verify proof
    if (
      !BURN_VERIFIER.verifyProof(
        proof.pA,
        proof.pB,
        proof.pC,
        [uint256(pendingCommitment), uint256(params.nullifierHash)]
      )
    ) {
      revert InvalidProof();
    }

    // state updates
    nullifierHashes[params.nullifierHash] = true;
    pendingCommitments[params.sender][ADMIN] = bytes32(0);

    // emit events
    emit Burn(params.sender, pendingCommitment);
  }
}
