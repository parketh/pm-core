// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { ReentrancyGuard } from '@openzeppelin/contracts/utils/ReentrancyGuard.sol';
import {
  IRegisterVerifier,
  ISendVerifier,
  IAcceptVerifier,
  ICancelVerifier,
  IMintVerifier,
  IRevealVerifier,
  IRevealToVerifier,
  IBurnVerifier
} from '../interfaces/IVerifier.sol';
import {
  DuplicateCommitment,
  ExistingSendRequest,
  InvalidProof,
  AlreadyRegistered,
  UnregisteredUser,
  NoPendingCommitment,
  AmountZero,
  MissingAdmin,
  MissingPublicKey,
  NotAdmin
} from '../Errors.sol';

abstract contract Private is ReentrancyGuard {
  ///////////////////////////
  // CONSTANTS
  ///////////////////////////

  address public immutable ADMIN;
  bytes32 public immutable ADMIN_PUBLIC_KEY_X;
  bytes32 public immutable ADMIN_PUBLIC_KEY_Y;
  IRegisterVerifier public immutable REGISTER_VERIFIER;
  ISendVerifier public immutable SEND_VERIFIER;
  IAcceptVerifier public immutable ACCEPT_VERIFIER;
  ICancelVerifier public immutable CANCEL_VERIFIER;
  IMintVerifier public immutable MINT_VERIFIER;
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
  mapping(address => PublicKey) public publicKeys;
  /// withdraw fee in basis points (10000 = 100%)
  uint32 public withdrawFeeBps;

  ///////////////////////////
  // TYPES
  ///////////////////////////

  struct PublicKey {
    bytes32 x;
    bytes32 y;
  }

  struct Proof {
    uint256[2] pA;
    uint256[2][2] pB;
    uint256[2] pC;
  }

  struct RegisterParams {
    /// public key
    PublicKey publicKey;
    /// initial encrypted balance
    bytes32 encryptedBalance;
    /// initial blinding
    bytes32 encryptedBlinding;
  }

  struct SendParams {
    /// recipient address
    address recipient;
    /// Poseidon hash of (sender, recipient, amount, nullifier)
    bytes32 commitment;
    /// use admin fallback for sharing encrypted data (must be enabled if recipient unregistered)
    bool useAdminFallback;
    /// ECDH encrypted (amount, nullifier) using sender's public key (for sender's records)
    bytes32 encryptedDataSender;
    /// ECDH encrypted (amount, nullifier) using recipient's public key
    /// or admin public key as fallback if recipient is unregistered
    bytes32 encryptedDataRecipient;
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
    /// amount to mint (unencrypted)
    uint256 amount;
    /// new encrypted balance
    bytes32 newEncryptedBalance;
    /// new blinding encrypted using sender's public key
    bytes32 newEncryptedBlinding;
  }

  struct BurnParams {
    /// amount to burn (unencrypted)
    uint256 amount;
    /// recipient address (can be different from spender)
    address recipient;
    /// new encrypted balance
    bytes32 newEncryptedBalance;
    /// new blinding encrypted using sender's public key
    bytes32 newEncryptedBlinding;
  }

  ///////////////////////////
  // EVENTS
  ///////////////////////////

  event Register(address indexed user, PublicKey publicKey);
  event Send(address indexed sender, address indexed recipient, bytes32 commitment);
  event ShareData(
    address indexed sender,
    address indexed recipient,
    bool useAdminFallback,
    bytes32 encryptedDataSender,
    bytes32 encryptedDataRecipient
  );
  event Accept(address indexed sender, address indexed recipient, bytes32 commitment);
  event Cancel(address indexed sender, address indexed recipient, bytes32 commitment);
  event Backup(address indexed user, bytes32 newEncryptedBlinding);
  event Reveal(address indexed user, uint256 amount);
  event RevealTo(address indexed user, address indexed viewer, bytes32 encryptedBalance);
  event Mint(address indexed user, uint256 amount);
  event Burn(address indexed user, address indexed recipient, uint256 amount, uint256 fee);
  event EncryptedBalance(address indexed user, bytes32 newEncryptedBalance);

  ///////////////////////////
  // MODIFIERS
  ///////////////////////////

  modifier onlyAdmin() {
    _onlyAdmin();
    _;
  }

  function _onlyAdmin() internal {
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
  /// @param _registerVerifier SNARK contract for verifying registrations
  /// @param _sendVerifier SNARK contract for verifying sends
  /// @param _acceptVerifier SNARK contract for verifying accepts
  /// @param _cancelVerifier SNARK contract for verifying cancels
  /// @param _mintVerifier SNARK contract for verifying mints
  /// @param _burnVerifier SNARK contract for accepting burn requests
  /// @param _revealVerifier SNARK contract for public verifiable balance reveals
  /// @param _revealToVerifier SNARK contract for permissioned verifiable balance reveals
  /// @param _withdrawFeeBps withdraw fee in basis points (10000 = 100%)
  constructor(
    address _admin,
    PublicKey memory _adminPublicKey,
    IRegisterVerifier _registerVerifier,
    ISendVerifier _sendVerifier,
    IAcceptVerifier _acceptVerifier,
    ICancelVerifier _cancelVerifier,
    IMintVerifier _mintVerifier,
    IBurnVerifier _burnVerifier,
    IRevealVerifier _revealVerifier,
    IRevealToVerifier _revealToVerifier,
    uint32 _withdrawFeeBps
  ) {
    // validity checks
    if (_admin == address(0)) {
      revert MissingAdmin();
    }
    if (_adminPublicKey.x == bytes32(0) || _adminPublicKey.y == bytes32(0)) {
      revert MissingPublicKey();
    }

    // state updates
    ADMIN = _admin;
    ADMIN_PUBLIC_KEY_X = _adminPublicKey.x;
    ADMIN_PUBLIC_KEY_Y = _adminPublicKey.y;
    REGISTER_VERIFIER = _registerVerifier;
    SEND_VERIFIER = _sendVerifier;
    ACCEPT_VERIFIER = _acceptVerifier;
    CANCEL_VERIFIER = _cancelVerifier;
    MINT_VERIFIER = _mintVerifier;
    BURN_VERIFIER = _burnVerifier;
    REVEAL_VERIFIER = _revealVerifier;
    REVEAL_TO_VERIFIER = _revealToVerifier;
    withdrawFeeBps = _withdrawFeeBps;
  }

  /// @notice Register a user
  /// @param params register params
  /// @param proof SNARK proof that starting balance is zero
  function register(RegisterParams calldata params, Proof calldata proof) external {
    // check user not yet registered
    if (publicKeys[msg.sender].x != bytes32(0) || publicKeys[msg.sender].y != bytes32(0)) {
      revert AlreadyRegistered();
    }

    // check public key is valid
    if (params.publicKey.x == bytes32(0) || params.publicKey.y == bytes32(0)) {
      revert MissingPublicKey();
    }

    // verify proof
    if (
      !REGISTER_VERIFIER.verifyProof(
        proof.pA,
        proof.pB,
        proof.pC,
        [
          uint256(params.encryptedBalance),
          uint256(params.encryptedBlinding),
          uint256(params.publicKey.x),
          uint256(params.publicKey.y)
        ]
      )
    ) {
      revert InvalidProof();
    }

    // state updates
    publicKeys[msg.sender] = params.publicKey;
    encryptedBalances[msg.sender] = params.encryptedBalance;

    emit Register(msg.sender, params.publicKey);
    emit Backup(msg.sender, params.encryptedBlinding);
    emit EncryptedBalance(msg.sender, params.encryptedBalance);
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

    // check sender is registered
    if (publicKeys[msg.sender].x == bytes32(0) || publicKeys[msg.sender].y == bytes32(0)) {
      revert UnregisteredUser(msg.sender);
    }

    // check recipient is registered
    if (
      !params.useAdminFallback &&
      (publicKeys[params.recipient].x == bytes32(0) || publicKeys[params.recipient].y == bytes32(0))
    ) {
      revert UnregisteredUser(params.recipient);
    }

    // verify proof
    PublicKey memory recipientPublicKey = params.useAdminFallback
      ? PublicKey({ x: ADMIN_PUBLIC_KEY_X, y: ADMIN_PUBLIC_KEY_Y })
      : publicKeys[params.recipient];
    if (
      !SEND_VERIFIER.verifyProof(
        proof.pA,
        proof.pB,
        proof.pC,
        [
          // send commitment
          uint256(uint160(address(msg.sender))),
          uint256(uint160(address(params.recipient))),
          uint256(params.commitment),
          // account ownership
          uint256(encryptedBalances[msg.sender]),
          uint256(params.newEncryptedBalance),
          // ECDH encrypted data for recipient
          uint256(recipientPublicKey.x),
          uint256(recipientPublicKey.y),
          uint256(params.encryptedDataRecipient),
          // ECDH encrypted data for sender backup
          uint256(publicKeys[msg.sender].x),
          uint256(publicKeys[msg.sender].y),
          uint256(params.encryptedDataSender),
          uint256(params.newEncryptedBlinding)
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
    emit EncryptedBalance(msg.sender, params.newEncryptedBalance);
    emit ShareData(
      msg.sender,
      params.recipient,
      params.useAdminFallback,
      params.encryptedDataSender,
      params.encryptedDataRecipient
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
      !ACCEPT_VERIFIER.verifyProof(
        proof.pA,
        proof.pB,
        proof.pC,
        [
          // send commitment
          uint256(uint160(address(params.sender))),
          uint256(uint160(address(msg.sender))),
          uint256(pendingCommitment),
          uint256(params.nullifierHash),
          // account ownership
          uint256(encryptedBalances[msg.sender]),
          uint256(params.newEncryptedBalance)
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
    emit EncryptedBalance(msg.sender, params.newEncryptedBalance);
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
      !CANCEL_VERIFIER.verifyProof(
        proof.pA,
        proof.pB,
        proof.pC,
        [
          // send commitment
          uint256(uint160(address(msg.sender))),
          uint256(uint160(address(params.recipient))),
          uint256(pendingCommitment),
          // account ownership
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
    emit EncryptedBalance(msg.sender, params.newEncryptedBalance);
  }

  /// @notice Send tokens to contract and request mint to account
  /// @notice Can only be called by admin
  /// @param params mint params
  function mint(MintParams calldata params, Proof calldata proof) external payable nonReentrant {
    // check recipient is registered
    if (publicKeys[msg.sender].x == bytes32(0) || publicKeys[msg.sender].y == bytes32(0)) {
      revert UnregisteredUser(msg.sender);
    }

    // check amount is non-zero
    if (params.amount == 0) {
      revert AmountZero();
    }

    // verify proof
    if (
      !MINT_VERIFIER.verifyProof(
        proof.pA,
        proof.pB,
        proof.pC,
        [uint256(encryptedBalances[msg.sender]), params.amount, uint256(params.newEncryptedBalance)]
      )
    ) {
      revert InvalidProof();
    }

    // transfer ETH or tokens to contract
    processDeposit(params.amount);

    // state updates
    encryptedBalances[msg.sender] = params.newEncryptedBalance;

    // emit events
    emit Mint(msg.sender, params.amount);
    emit Backup(msg.sender, params.newEncryptedBlinding);
    emit EncryptedBalance(msg.sender, params.newEncryptedBalance);
  }

  /// @notice Implemented by child contract
  function processDeposit(uint256 amount) internal virtual;

  /// @notice Burn funds from an account to receive ETH or tokens
  /// @param params burn params
  function burn(BurnParams calldata params, Proof calldata proof) external payable nonReentrant {
    // check recipient is registered
    if (
      publicKeys[params.recipient].x == bytes32(0) || publicKeys[params.recipient].y == bytes32(0)
    ) {
      revert UnregisteredUser(params.recipient);
    }

    // check amount is non-zero
    if (params.amount == 0) {
      revert AmountZero();
    }

    // verify proof
    if (
      !BURN_VERIFIER.verifyProof(
        proof.pA,
        proof.pB,
        proof.pC,
        [uint256(encryptedBalances[msg.sender]), params.amount, uint256(params.newEncryptedBalance)]
      )
    ) {
      revert InvalidProof();
    }

    // process withdrawal
    uint256 amountExclFee = ((10000 - withdrawFeeBps) * params.amount) / 10000;
    uint256 fee = params.amount - amountExclFee;
    processWithdraw(params.recipient, amountExclFee, fee);

    // state updates
    encryptedBalances[msg.sender] = params.newEncryptedBalance;

    // emit events
    emit Burn(msg.sender, params.recipient, params.amount, fee);
    emit EncryptedBalance(msg.sender, params.newEncryptedBalance);
  }

  /// @notice Implemented by child contract
  function processWithdraw(address recipient, uint256 amountExclFee, uint256 fee) internal virtual;

  /// @notice Reveal a balance publicly
  /// @param balance balance to reveal (unencrypted)
  /// @param proof SNARK proof of balance correctness
  function reveal(uint256 balance, Proof calldata proof) external {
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

  /// @notice Reveal a balance to a specific viewer
  /// @param viewer viewer address
  /// @param reencryptedBalance balance reencrypted using viewer's public key
  /// @param proof SNARK proof of account ownership + balance reencryption
  function revealTo(address viewer, bytes32 reencryptedBalance, Proof calldata proof) external {
    // check viewer is registered
    PublicKey storage viewerPublicKey = publicKeys[viewer];
    if (viewerPublicKey.x == bytes32(0) || viewerPublicKey.y == bytes32(0)) {
      revert UnregisteredUser(viewer);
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
          uint256(viewerPublicKey.x),
          uint256(viewerPublicKey.y),
          uint256(reencryptedBalance)
        ]
      )
    ) {
      revert InvalidProof();
    }

    emit RevealTo(msg.sender, viewer, reencryptedBalance);
  }

  /// @notice Set withdraw fee
  /// @param newWithdrawFeeBps new withdraw fee in basis points (10000 = 100%)
  function setWithdrawFee(uint32 newWithdrawFeeBps) external onlyAdmin {
    withdrawFeeBps = newWithdrawFeeBps;
  }
}
