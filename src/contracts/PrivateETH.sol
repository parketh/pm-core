// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { Private } from './Private.sol';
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
  WrongAmountTransferred,
  EthTransferred,
  WithdrawFailed,
  FeePaymentFailed
} from '../Errors.sol';

contract PrivateETH is Private {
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
  )
    Private(
      _admin,
      _adminPublicKey,
      _registerVerifier,
      _sendVerifier,
      _acceptVerifier,
      _cancelVerifier,
      _wrapVerifier,
      _unwrapVerifier,
      _revealVerifier,
      _revealToVerifier,
      _withdrawFeeBps
    )
  {}

  function processDeposit(uint256 amount) internal override {
    if (msg.value != amount) {
      revert WrongAmountTransferred(msg.value, amount);
    }
  }

  function processWithdraw(
    address recipient,
    uint256 amountExclFee,
    uint256 fee
  ) internal override {
    // sanity checks
    if (msg.value != 0) {
      revert EthTransferred();
    }

    // transfer ETH to recipient
    (bool success, ) = recipient.call{ value: amountExclFee }('');
    if (!success) {
      revert WithdrawFailed();
    }

    // transfer fee to admin
    if (fee > 0) {
      (success, ) = ADMIN.call{ value: fee }('');
      if (!success) {
        revert FeePaymentFailed();
      }
    }
  }
}
