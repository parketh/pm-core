// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { IERC20 } from '@openzeppelin/contracts/token/ERC20/IERC20.sol';
import { SafeERC20 } from '@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol';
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
import { EthTransferred } from '../Errors.sol';

contract PrivateERC20 is Private {
  using SafeERC20 for IERC20;
  IERC20 public token;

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
    uint32 _withdrawFeeBps,
    IERC20 _token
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
  {
    token = _token;
  }

  function processDeposit(uint256 amount) internal override {
    // validity check
    if (msg.value != 0) {
      revert EthTransferred();
    }

    // transfer tokens to contract
    token.safeTransferFrom(msg.sender, address(this), amount);
  }

  function processWithdraw(
    address recipient,
    uint256 amountExclFee,
    uint256 fee
  ) internal override {
    // validity check
    if (msg.value != 0) {
      revert EthTransferred();
    }

    // transfer tokens
    token.safeTransfer(recipient, amountExclFee);

    // transfer fee to admin
    if (fee > 0) {
      token.safeTransfer(ADMIN, fee);
    }
  }
}
