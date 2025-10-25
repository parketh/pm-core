// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ISenderVerifier {
  function verifyProof(
    uint256[2] calldata _pA,
    uint256[2][2] calldata _pB,
    uint256[2] calldata _pC,
    uint256[5] calldata _pubSignals
  ) external view returns (bool);
}

interface IRecipientVerifier {
  function verifyProof(
    uint256[2] calldata _pA,
    uint256[2][2] calldata _pB,
    uint256[2] calldata _pC,
    uint256[4] calldata _pubSignals
  ) external view returns (bool);
}

interface IRevealVerifier {
  function verifyProof(
    uint256[2] calldata _pA,
    uint256[2][2] calldata _pB,
    uint256[2] calldata _pC,
    uint256[2] calldata _pubSignals
  ) external view returns (bool);
}

interface IRevealToVerifier {
  function verifyProof(
    uint256[2] calldata _pA,
    uint256[2][2] calldata _pB,
    uint256[2] calldata _pC,
    uint256[3] calldata _pubSignals
  ) external view returns (bool);
}

interface IBurnVerifier {
  function verifyProof(
    uint256[2] calldata _pA,
    uint256[2][2] calldata _pB,
    uint256[2] calldata _pC,
    uint256[2] calldata _pubSignals
  ) external view returns (bool);
}
