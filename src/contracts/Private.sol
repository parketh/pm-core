// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { ReentrancyGuard } from '@openzeppelin/contracts/utils/ReentrancyGuard.sol';
import {
  IRegisterVerifier,
  ISendVerifier,
  IAcceptVerifier,
  ICancelVerifier,
  IWrapVerifier,
  IUnwrapVerifier,
  IRevealVerifier,
  IRevealToVerifier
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
  NotAdmin,
  RecipientIsSender,
  InvalidFee,
  FeeUnchanged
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
  IWrapVerifier public immutable WRAP_VERIFIER;
  IUnwrapVerifier public immutable UNWRAP_VERIFIER;
  IRevealVerifier public immutable REVEAL_VERIFIER;
  IRevealToVerifier public immutable REVEAL_TO_VERIFIER;

  ///////////////////////////
  // STATE
  ///////////////////////////

  /// encrypted account balances
  /// Encrypt(balance||secret, secret)
  mapping(address => bytes32) public encryptedBalances;
  /// send commitments
  mapping(bytes32 => bool) public commitments;
  /// spent commitments
  mapping(bytes32 => bool) public spentCommitments;
  /// mapping of (sender, recipient) -> commitment
  /// where commitment = Poseidon(sender, recipient, amount, nullifier)
  mapping(address => mapping(address => bytes32)) public pendingCommitments;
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

  ///////////////////////////
  // EVENTS
  ///////////////////////////

  event Register(address indexed user, PublicKey publicKey);
  event Send(address indexed sender, address indexed recipient, bytes32 commitment);
  event ShareData(
    address indexed sender,
    address indexed recipient,
    bool useAdminFallback,
    bytes32 encryptedAmount,
    bytes32 encryptedNullifier
  );
  event Accept(address indexed sender, address indexed recipient, bytes32 commitment);
  event Cancel(address indexed sender, address indexed recipient, bytes32 commitment);
  event Reveal(address indexed user, uint256 amount);
  event RevealTo(
    address indexed user,
    address indexed viewer,
    bytes32 encryptedBalance,
    bytes32 encryptedSecret
  );
  event Wrap(address indexed user, uint256 amount);
  event Unwrap(address indexed user, address indexed recipient, uint256 amount, uint256 fee);
  event EncryptedBalance(address indexed user, bytes32 encryptedBalance, bytes32 encryptedSecret);
  event SetWithdrawFee(uint32 newWithdrawFeeBps);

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
  /// @param _registerVerifier SNARK contract for verifying registrations
  /// @param _sendVerifier SNARK contract for verifying sends
  /// @param _acceptVerifier SNARK contract for verifying accepts
  /// @param _cancelVerifier SNARK contract for verifying cancels
  /// @param _wrapVerifier SNARK contract for verifying wrap
  /// @param _unwrapVerifier SNARK contract for verifying unwrap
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
    IWrapVerifier _wrapVerifier,
    IUnwrapVerifier _unwrapVerifier,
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
    WRAP_VERIFIER = _wrapVerifier;
    UNWRAP_VERIFIER = _unwrapVerifier;
    REVEAL_VERIFIER = _revealVerifier;
    REVEAL_TO_VERIFIER = _revealToVerifier;
    withdrawFeeBps = _withdrawFeeBps;
  }

  /// @notice Register params
  /// @param publicKey public key
  /// @param encryptedBalance initial encrypted balance
  /// @param encryptedSecret initial encrypted secret
  struct RegisterParams {
    PublicKey publicKey;
    bytes32 encryptedBalance;
    bytes32 encryptedSecret;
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
          uint256(params.encryptedSecret),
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
    emit EncryptedBalance(msg.sender, params.encryptedBalance, params.encryptedSecret);
  }

  /// @notice Send params
  /// @param recipient recipient address
  /// @param commitment send commitment
  /// @param useAdminFallback use admin fallback for sharing encrypted data (required if recipient unregistered)
  /// @param encryptedAmount ECDH secret sharing encryption of amount
  /// @param encryptedNullifier ECDH secret sharing encryption of nullifier
  /// @param newEncryptedBalance new encrypted balance
  /// @param newEncryptedSecret new encrypted secret
  struct SendParams {
    address recipient;
    bytes32 commitment;
    bool useAdminFallback;
    bytes32 encryptedAmount;
    bytes32 encryptedNullifier;
    bytes32 newEncryptedBalance;
    bytes32 newEncryptedSecret;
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

    // prevent sending to self
    if (msg.sender == params.recipient) {
      revert RecipientIsSender();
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
          uint256(params.newEncryptedSecret),
          // ECDH encrypted data
          uint256(recipientPublicKey.x),
          uint256(recipientPublicKey.y),
          uint256(params.encryptedAmount),
          uint256(params.encryptedNullifier)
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
    emit EncryptedBalance(msg.sender, params.newEncryptedBalance, params.newEncryptedSecret);
    emit ShareData(
      msg.sender,
      params.recipient,
      params.useAdminFallback,
      params.encryptedAmount,
      params.encryptedNullifier
    );
  }

  /// @notice Accept params
  /// @param sender sender address
  /// @param newEncryptedBalance new encrypted balance
  /// @param newEncryptedSecret new encrypted secret
  struct AcceptParams {
    address sender;
    bytes32 newEncryptedBalance;
    bytes32 newEncryptedSecret;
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

    // check user is registered
    if (publicKeys[msg.sender].x == bytes32(0) || publicKeys[msg.sender].y == bytes32(0)) {
      revert UnregisteredUser(msg.sender);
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
          // account ownership
          uint256(encryptedBalances[msg.sender]),
          uint256(params.newEncryptedBalance),
          uint256(params.newEncryptedSecret)
        ]
      )
    ) {
      revert InvalidProof();
    }

    // state updates
    spentCommitments[pendingCommitment] = true;
    pendingCommitments[params.sender][msg.sender] = bytes32(0);
    encryptedBalances[msg.sender] = params.newEncryptedBalance;

    // emit events
    emit Accept(params.sender, msg.sender, pendingCommitment);
    emit EncryptedBalance(msg.sender, params.newEncryptedBalance, params.newEncryptedSecret);
  }

  /// @notice Cancel params
  /// @param recipient recipient address
  /// @param newEncryptedBalance new encrypted balance
  /// @param newEncryptedSecret new encrypted secret
  struct CancelParams {
    address recipient;
    bytes32 newEncryptedBalance;
    bytes32 newEncryptedSecret;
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
          uint256(params.newEncryptedBalance),
          uint256(params.newEncryptedSecret)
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
    emit EncryptedBalance(msg.sender, params.newEncryptedBalance, params.newEncryptedSecret);
  }

  /// @notice Wrap params
  /// @param amount amount to wrap (unencrypted)
  /// @param newEncryptedBalance new encrypted balance
  struct WrapParams {
    uint256 amount;
    bytes32 newEncryptedBalance;
    bytes32 newEncryptedSecret;
  }

  /// @notice Send tokens or ETH to contract wrap them to encrypted form
  /// @param params wrap params
  function wrap(WrapParams calldata params, Proof calldata proof) external payable nonReentrant {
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
      !WRAP_VERIFIER.verifyProof(
        proof.pA,
        proof.pB,
        proof.pC,
        [
          uint256(encryptedBalances[msg.sender]),
          params.amount,
          uint256(params.newEncryptedBalance),
          uint256(params.newEncryptedSecret)
        ]
      )
    ) {
      revert InvalidProof();
    }

    // transfer ETH or tokens to contract
    processDeposit(params.amount);

    // state updates
    encryptedBalances[msg.sender] = params.newEncryptedBalance;

    // emit events
    emit Wrap(msg.sender, params.amount);
    emit EncryptedBalance(msg.sender, params.newEncryptedBalance, params.newEncryptedSecret);
  }

  /// @notice Implemented by child contract
  function processDeposit(uint256 amount) internal virtual;

  /// @notice Unwrap params
  /// @param amount amount to unwrap (unencrypted)
  /// @param recipient recipient address
  /// @param newEncryptedBalance new encrypted balance
  /// @param newEncryptedSecret new encrypted secret
  struct UnwrapParams {
    uint256 amount;
    address recipient;
    bytes32 newEncryptedBalance;
    bytes32 newEncryptedSecret;
  }

  /// @notice Unwrap funds from an account to receive unencrypted ETH or tokens
  /// @param params unwrap params
  function unwrap(
    UnwrapParams calldata params,
    Proof calldata proof
  ) external payable nonReentrant {
    // check sender is registered
    if (publicKeys[msg.sender].x == bytes32(0) || publicKeys[msg.sender].y == bytes32(0)) {
      revert UnregisteredUser(msg.sender);
    }

    // check amount is non-zero
    if (params.amount == 0) {
      revert AmountZero();
    }

    // verify proof
    if (
      !UNWRAP_VERIFIER.verifyProof(
        proof.pA,
        proof.pB,
        proof.pC,
        [
          uint256(encryptedBalances[msg.sender]),
          params.amount,
          uint256(params.newEncryptedBalance),
          uint256(params.newEncryptedSecret)
        ]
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
    emit Unwrap(msg.sender, params.recipient, params.amount, fee);
    emit EncryptedBalance(msg.sender, params.newEncryptedBalance, params.newEncryptedSecret);
  }

  /// @notice Implemented by child contract
  function processWithdraw(address recipient, uint256 amountExclFee, uint256 fee) internal virtual;

  /// @notice Reveal a balance publicly
  /// @param balance balance to reveal (unencrypted)
  /// @param proof SNARK proof of balance correctness
  function reveal(uint256 balance, Proof calldata proof) external {
    // check sender is registered
    if (publicKeys[msg.sender].x == bytes32(0) || publicKeys[msg.sender].y == bytes32(0)) {
      revert UnregisteredUser(msg.sender);
    }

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

  /// @notice Reveal to params
  /// @param viewer viewer address
  /// @param reencryptedSecret secret reencrypted using viewer's public key
  struct RevealToParams {
    address viewer;
    bytes32 reencryptedSecret;
  }

  /// @notice Reveal a balance to a specific viewer
  /// @param params reveal to params
  /// @param proof SNARK proof of account ownership + balance reencryption
  function revealTo(RevealToParams calldata params, Proof calldata proof) external {
    // check sender is registered
    if (publicKeys[msg.sender].x == bytes32(0) || publicKeys[msg.sender].y == bytes32(0)) {
      revert UnregisteredUser(msg.sender);
    }

    // check viewer is registered
    PublicKey storage viewerPublicKey = publicKeys[params.viewer];
    if (viewerPublicKey.x == bytes32(0) || viewerPublicKey.y == bytes32(0)) {
      revert UnregisteredUser(params.viewer);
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
          uint256(params.reencryptedSecret)
        ]
      )
    ) {
      revert InvalidProof();
    }

    emit RevealTo(msg.sender, params.viewer, encryptedBalance, params.reencryptedSecret);
  }

  /// @notice Set withdraw fee
  /// @param newWithdrawFeeBps new withdraw fee in basis points (10000 = 100%)
  function setWithdrawFee(uint32 newWithdrawFeeBps) external onlyAdmin {
    // check fee is valid
    if (newWithdrawFeeBps == withdrawFeeBps) {
      revert FeeUnchanged();
    }
    if (newWithdrawFeeBps > 10000) {
      revert InvalidFee();
    }

    // state updates
    withdrawFeeBps = newWithdrawFeeBps;

    // emit events
    emit SetWithdrawFee(newWithdrawFeeBps);
  }
}
