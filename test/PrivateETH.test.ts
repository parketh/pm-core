import { Contract } from 'ethers'
import { ethers } from 'hardhat'
import { SignerWithAddress } from '@nomiclabs/hardhat-ethers/signers'
import { expect } from './shared/expect'
import { bigintToHex, padHex } from '../utils/types.utils'
import {
  generatePrivateKey,
  getPublicKey,
  PublicKey,
  toSolidityInput as toSolidityInputKeypair,
} from '../utils/keypair.utils'
import { generateProof, toSolidityInput as toSolidityInputProof } from '../utils/proof.utils'
import { poseidon } from '@iden3/js-crypto'
import {
  generateSecret,
  generateNullifier,
  encryptSelf,
  decryptSelf,
  decryptSelfPacked,
  decryptECDH,
  encryptECDH,
  encryptSelfPacked,
} from '../utils/ecdh.utils'
import { utils } from 'ffjavascript'
import assert from 'assert'

describe('PrivateETH', function () {
  const WITHDRAW_FEE_BPS = 30 // 0.3%

  let privateETH: Contract
  let registerVerifier: Contract
  let sendVerifier: Contract
  let acceptVerifier: Contract
  let cancelVerifier: Contract
  let wrapVerifier: Contract
  let unwrapVerifier: Contract
  let revealVerifier: Contract
  let revealToVerifier: Contract
  let admin: SignerWithAddress
  let adminPrivKey: bigint
  let adminPubKey: PublicKey
  let alice: SignerWithAddress
  let bob: SignerWithAddress
  let charlie: SignerWithAddress
  let alicePrivKey: bigint
  let alicePubKey: PublicKey
  let bobPrivKey: bigint
  let bobPubKey: PublicKey
  let charliePrivKey: bigint
  let charliePubKey: PublicKey

  beforeEach(async () => {
    // deploy verifier contracts
    const verifierNames = [
      'RegisterVerifier',
      'SendVerifier',
      'AcceptVerifier',
      'CancelVerifier',
      'WrapVerifier',
      'UnwrapVerifier',
      'RevealVerifier',
      'RevealToVerifier',
    ]

    const verifiers: Record<string, Contract> = {}
    for (const name of verifierNames) {
      const Verifier = await ethers.getContractFactory(name)
      const verifier = await Verifier.deploy()
      await verifier.deployed()
      verifiers[name] = verifier
    }
    registerVerifier = verifiers['RegisterVerifier']
    sendVerifier = verifiers['SendVerifier']
    acceptVerifier = verifiers['AcceptVerifier']
    cancelVerifier = verifiers['CancelVerifier']
    wrapVerifier = verifiers['WrapVerifier']
    unwrapVerifier = verifiers['UnwrapVerifier']
    revealVerifier = verifiers['RevealVerifier']
    revealToVerifier = verifiers['RevealToVerifier']

    // generate admin keypair
    adminPrivKey = await generatePrivateKey()
    adminPubKey = await getPublicKey(adminPrivKey)

    // get signers
    ;[admin, alice, bob, charlie] = await ethers.getSigners()

    // generate user keypairs
    alicePrivKey = await generatePrivateKey('alice')
    alicePubKey = await getPublicKey(alicePrivKey)
    bobPrivKey = await generatePrivateKey('bob')
    bobPubKey = await getPublicKey(bobPrivKey)
    charliePrivKey = await generatePrivateKey('charlie')
    charliePubKey = await getPublicKey(charliePrivKey)

    // deploy PrivateETH contract
    const PrivateETH = await ethers.getContractFactory('PrivateETH')
    privateETH = await PrivateETH.deploy(
      admin.address,
      {
        x: bigintToHex(adminPubKey.x),
        y: bigintToHex(adminPubKey.y),
      },
      registerVerifier.address,
      sendVerifier.address,
      acceptVerifier.address,
      cancelVerifier.address,
      wrapVerifier.address,
      unwrapVerifier.address,
      revealVerifier.address,
      revealToVerifier.address,
      WITHDRAW_FEE_BPS,
    )
    await privateETH.deployed()
  })

  it('constructor(): should init state correctly and emit events', async () => {
    const contractAdmin = await privateETH.ADMIN()
    expect(contractAdmin).to.equal(admin.address)

    const contractAdminPublicKeyX = await privateETH.ADMIN_PUBLIC_KEY_X()
    expect(contractAdminPublicKeyX).to.equal(bigintToHex(adminPubKey.x))

    const contractAdminPublicKeyY = await privateETH.ADMIN_PUBLIC_KEY_Y()
    expect(contractAdminPublicKeyY).to.equal(bigintToHex(adminPubKey.y))

    const contractRegisterVerifier = await privateETH.REGISTER_VERIFIER()
    expect(contractRegisterVerifier).to.equal(registerVerifier.address)

    const contractSendVerifier = await privateETH.SEND_VERIFIER()
    expect(contractSendVerifier).to.equal(sendVerifier.address)

    const contractAcceptVerifier = await privateETH.ACCEPT_VERIFIER()
    expect(contractAcceptVerifier).to.equal(acceptVerifier.address)

    const contractCancelVerifier = await privateETH.CANCEL_VERIFIER()
    expect(contractCancelVerifier).to.equal(cancelVerifier.address)

    const contractWrapVerifier = await privateETH.WRAP_VERIFIER()
    expect(contractWrapVerifier).to.equal(wrapVerifier.address)

    const contractUnwrapVerifier = await privateETH.UNWRAP_VERIFIER()
    expect(contractUnwrapVerifier).to.equal(unwrapVerifier.address)

    const contractRevealVerifier = await privateETH.REVEAL_VERIFIER()
    expect(contractRevealVerifier).to.equal(revealVerifier.address)

    const contractRevealToVerifier = await privateETH.REVEAL_TO_VERIFIER()
    expect(contractRevealToVerifier).to.equal(revealToVerifier.address)

    const contractWithdrawFeeBps = await privateETH.withdrawFeeBps()
    expect(contractWithdrawFeeBps).to.equal(WITHDRAW_FEE_BPS)

    // check events
    const deploymentTx = await privateETH.deployTransaction.wait()
    const event = (deploymentTx as any).events[0]
    expect(event.event).to.equal('SetWithdrawFee')
    expect(event.args.newWithdrawFeeBps).to.equal(WITHDRAW_FEE_BPS)
  })

  it('constructor(): should revert for missing admin params', async () => {
    const PrivateETH = await ethers.getContractFactory('PrivateETH')

    await expect(
      PrivateETH.deploy(
        padHex('0x0', 40),
        {
          x: bigintToHex(adminPubKey.x),
          y: bigintToHex(adminPubKey.y),
        },
        registerVerifier.address,
        sendVerifier.address,
        acceptVerifier.address,
        cancelVerifier.address,
        wrapVerifier.address,
        unwrapVerifier.address,
        revealVerifier.address,
        revealToVerifier.address,
        WITHDRAW_FEE_BPS,
      ),
    ).to.be.revertedWith('MissingAdmin')

    await expect(
      PrivateETH.deploy(
        admin.address,
        {
          x: padHex('0x0'),
          y: padHex('0x0'),
        },
        registerVerifier.address,
        sendVerifier.address,
        acceptVerifier.address,
        cancelVerifier.address,
        wrapVerifier.address,
        unwrapVerifier.address,
        revealVerifier.address,
        revealToVerifier.address,
        WITHDRAW_FEE_BPS,
      ),
    ).to.be.revertedWith('MissingPublicKey')
  })

  it('register(): should register a user correctly', async () => {
    const { encryptedBalance, proof, registerParams } = await prepareRegister(
      alicePrivKey,
      alicePubKey,
    )
    const tx = await privateETH.connect(alice).register(registerParams, proof.proof)
    const receipt = await tx.wait()

    // check state
    const contractPublicKey = await privateETH.publicKeys(alice.address)
    expect(contractPublicKey.x).to.equal(bigintToHex(alicePubKey.x))
    expect(contractPublicKey.y).to.equal(bigintToHex(alicePubKey.y))
    const contractEncryptedBalance = await privateETH.encryptedBalances(alice.address)
    expect(contractEncryptedBalance).to.equal(bigintToHex(encryptedBalance))

    // check events
    const registerEvt = receipt.events[0]
    expect(registerEvt.event).to.equal('Register')
    expect(registerEvt.args.user).to.equal(alice.address)
    expect(registerEvt.args.publicKey.x).to.equal(bigintToHex(alicePubKey.x))
    expect(registerEvt.args.publicKey.y).to.equal(bigintToHex(alicePubKey.y))

    const encryptedBalanceEvt = receipt.events[1]
    expect(encryptedBalanceEvt.event).to.equal('EncryptedBalance')
    expect(encryptedBalanceEvt.args.user).to.equal(alice.address)
    expect(encryptedBalanceEvt.args.encryptedBalance).to.equal(bigintToHex(encryptedBalance))
  })

  it('register(): should revert if public key is empty', async () => {
    const { registerParams, proof } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(
      privateETH
        .connect(alice)
        .register(
          { ...registerParams, publicKey: toSolidityInputKeypair({ x: 0n, y: 0n }) },
          proof.proof,
        ),
    ).to.be.revertedWith('MissingPublicKey')
  })

  it('register(): should revert if user already registered', async () => {
    // register user
    const { registerParams, proof } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParams, proof.proof)).to.not.be.reverted

    // register user again
    await expect(
      privateETH.connect(alice).register(registerParams, proof.proof),
    ).to.be.revertedWith('AlreadyRegistered')
  })

  it('register(): should fail to generate proof if starting balance is non-zero', async () => {
    // suppress error output
    const originalConsoleError = console.error
    console.error = () => {}
    let error: Error | null = null
    try {
      await prepareRegister(alicePrivKey, alicePubKey, 1n)
    } catch (err) {
      error = err as Error
    } finally {
      console.error = originalConsoleError // restore console error
    }
    expect(error).to.not.be.null
  })

  it('register(): should reject for invalid proof', async () => {
    const { proof, registerParams } = await prepareRegister(alicePrivKey, alicePubKey)

    // register with incorrect pubkey
    await expect(
      privateETH
        .connect(alice)
        .register({ ...registerParams, publicKey: toSolidityInputKeypair(bobPubKey) }, proof.proof),
    ).to.be.revertedWith('InvalidProof')

    // register with incorrect encrypted balance
    await expect(
      privateETH
        .connect(alice)
        .register({ ...registerParams, encryptedBalance: bigintToHex(1n) }, proof.proof),
    ).to.be.revertedWith('InvalidProof')

    // register with tampered proof
    await expect(
      privateETH
        .connect(alice)
        .register(registerParams, { ...proof.proof, pA: [bigintToHex(1n), bigintToHex(2n)] }),
    ).to.be.revertedWith('InvalidProof')
  })

  it('wrap(): should wrap funds to a user correctly', async () => {
    // register alice
    const { encryptedBalance, encryptedSecret, proof, registerParams } = await prepareRegister(
      alicePrivKey,
      alicePubKey,
    )
    await expect(privateETH.connect(alice).register(registerParams, proof.proof)).to.not.be.reverted

    // cache balances
    const aliceBalanceBefore = await ethers.provider.getBalance(alice.address)
    const contractBalanceBefore = await ethers.provider.getBalance(privateETH.address)

    // alice wrap ETH -> pETH
    const {
      newEncryptedBalance,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalance,
      encryptedSecret,
    )
    const tx = await privateETH
      .connect(alice)
      .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') })
    const receipt = await tx.wait()

    // check state
    const contractEncryptedBalance = await privateETH.encryptedBalances(alice.address)
    expect(contractEncryptedBalance).to.equal(bigintToHex(newEncryptedBalance))

    // check balances
    const gasFee = receipt.gasUsed.mul(receipt.effectiveGasPrice)
    const aliceBalanceAfter = await ethers.provider.getBalance(alice.address)
    const contractBalanceAfter = await ethers.provider.getBalance(privateETH.address)
    expect(aliceBalanceAfter).to.equal(
      aliceBalanceBefore.sub(ethers.utils.parseEther('1')).sub(gasFee),
    )
    expect(contractBalanceAfter).to.equal(contractBalanceBefore.add(ethers.utils.parseEther('1')))

    // check emitted events
    const wrapEvt = receipt.events[0]
    expect(wrapEvt.event).to.equal('Wrap')
    expect(wrapEvt.args.user).to.equal(alice.address)
    expect(wrapEvt.args.amount).to.equal(ethers.utils.parseEther('1').toString())

    const encryptedBalanceEvt = receipt.events[1]
    expect(encryptedBalanceEvt.event).to.equal('EncryptedBalance')
    expect(encryptedBalanceEvt.args.user).to.equal(alice.address)
    expect(encryptedBalanceEvt.args.encryptedBalance).to.equal(bigintToHex(newEncryptedBalance))
  })

  it('wrap(): should revert for unregistered sender', async () => {
    // register alice
    const { encryptedBalance, encryptedSecret } = await prepareRegister(alicePrivKey, alicePubKey)

    // alice wrap ETH -> pETH
    const { proof: wrapProof, wrapParams } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalance,
      encryptedSecret,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.be.revertedWith('UnregisteredUser')
  })

  it('wrap(): should revert if wrapping zero amount', async () => {
    // register alice
    const {
      encryptedBalance,
      encryptedSecret,
      proof: registerProof,
      registerParams,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParams, registerProof.proof)).to.not.be
      .reverted

    // try gen wrap proof
    // suppress error output
    const originalConsoleError = console.error
    console.error = () => {}
    let error: Error | null = null
    try {
      await prepareWrap(
        alicePrivKey,
        ethers.utils.parseEther('0').toString(),
        encryptedBalance,
        encryptedSecret,
      )
    } catch (err) {
      error = err as Error
    } finally {
      console.error = originalConsoleError // restore console error
    }
    expect(error).to.not.be.null

    // gen valid wrap proof but pass 0 amount
    const { proof: wrapProof, wrapParams } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalance,
      encryptedSecret,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap({ ...wrapParams, amount: ethers.utils.parseEther('0').toString() }, wrapProof.proof, {
          value: ethers.utils.parseEther('1'),
        }),
    ).to.be.revertedWith('AmountZero')
  })

  it('wrap(): should revert if sending wrong amount', async () => {
    // register alice
    const {
      encryptedBalance,
      encryptedSecret,
      proof: registerProof,
      registerParams,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParams, registerProof.proof)).to.not.be
      .reverted

    // wrap
    const { proof: wrapProof, wrapParams } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalance,
      encryptedSecret,
    )
    await expect(
      privateETH.connect(alice).wrap(wrapParams, wrapProof.proof, {
        value: ethers.utils.parseEther('2'),
      }),
    ).to.be.revertedWith('WrongAmountTransferred')
  })

  it('wrap(): should revert for invalid proof or inputs', async () => {
    // register alice
    const {
      encryptedBalance,
      encryptedSecret,
      proof: registerProof,
      registerParams,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParams, registerProof.proof)).to.not.be
      .reverted

    // generate wrap proof
    const { proof: wrapProof, wrapParams } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalance,
      encryptedSecret,
    )

    // wrap with incorrect amount
    await expect(
      privateETH
        .connect(alice)
        .wrap({ ...wrapParams, amount: ethers.utils.parseEther('2').toString() }, wrapProof.proof, {
          value: ethers.utils.parseEther('1'),
        }),
    ).to.be.revertedWith('InvalidProof')

    // wrap with incorrect encrypted balance
    await expect(
      privateETH
        .connect(alice)
        .wrap({ ...wrapParams, newEncryptedBalance: bigintToHex(1n) }, wrapProof.proof, {
          value: ethers.utils.parseEther('1'),
        }),
    ).to.be.revertedWith('InvalidProof')

    // wrap with tampered proof
    await expect(
      privateETH.connect(alice).wrap(
        wrapParams,
        { ...wrapProof.proof, pA: [bigintToHex(1n), bigintToHex(2n)] },
        {
          value: ethers.utils.parseEther('1'),
        },
      ),
    ).to.be.revertedWith('InvalidProof')
  })

  it('send(): should send funds and emit events', async () => {
    // register alice
    const {
      encryptedBalance: balanceAlice,
      encryptedSecret: secretAlice,
      proof: proofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, proofA.proof)).to.not.be
      .reverted

    // register bob
    const { proof: proofB, registerParams: registerParamsB } = await prepareRegister(
      bobPrivKey,
      bobPubKey,
    )
    await expect(privateETH.connect(bob).register(registerParamsB, proofB.proof)).to.not.be.reverted

    // alice wrap ETH -> pETH
    const {
      newEncryptedBalance: balanceAlice2,
      newEncryptedSecret: secretAlice2,
      proof: wrapProofA,
      wrapParams: wrapParamsA,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      balanceAlice,
      secretAlice,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParamsA, wrapProofA.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // cache state
    const contractBalanceBobBefore = await privateETH.encryptedBalances(bob.address)

    // send funds from alice to bob
    const {
      newEncryptedBalance: balanceAlice3,
      newEncryptedSecret: secretAlice3,
      proof: proofSend,
      sendParams: sendParamsSend,
    } = await prepareSend(
      alice.address,
      bob.address,
      balanceAlice2,
      secretAlice2,
      ethers.utils.parseEther('1').toString(),
      alicePrivKey,
      bobPubKey,
      false,
    )
    const tx = await privateETH.connect(alice).send(sendParamsSend, proofSend.proof)
    const receipt = await tx.wait()

    // check state
    const contractBalanceAlice = await privateETH.encryptedBalances(alice.address)
    const decryptedSecret = await decryptSelf(secretAlice3, alicePrivKey)
    const { input0: decryptedBalance } = await decryptSelfPacked(
      BigInt(contractBalanceAlice),
      decryptedSecret,
    )
    expect(decryptedBalance.toString()).to.equal(ethers.utils.parseEther('0').toString())
    const contractBalanceBob = await privateETH.encryptedBalances(bob.address)
    expect(contractBalanceBob).to.equal(contractBalanceBobBefore) // unchanged

    // check emitted events
    const sendEvt = receipt.events[0]
    expect(sendEvt.event).to.equal('Send')
    expect(sendEvt.args.sender).to.equal(alice.address)
    expect(sendEvt.args.recipient).to.equal(bob.address)
    expect(sendEvt.args.useAdminFallback).to.equal(false)
    expect(sendEvt.args.encryptedAmount).to.equal(sendParamsSend.encryptedAmount)
    expect(sendEvt.args.encryptedNullifier).to.equal(sendParamsSend.encryptedNullifier)

    const encryptedBalanceEvt = receipt.events[1]
    expect(encryptedBalanceEvt.event).to.equal('EncryptedBalance')
    expect(encryptedBalanceEvt.args.user).to.equal(alice.address)
    expect(encryptedBalanceEvt.args.encryptedBalance).to.equal(bigintToHex(balanceAlice3))
  })

  it('send(): should be able to have multiple send requests', async () => {
    // register alice
    const {
      encryptedBalance: balanceAlice,
      encryptedSecret: secretAlice,
      proof: proofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, proofA.proof)).to.not.be
      .reverted

    // register bob
    const { proof: proofB, registerParams: registerParamsB } = await prepareRegister(
      bobPrivKey,
      bobPubKey,
    )
    await expect(privateETH.connect(bob).register(registerParamsB, proofB.proof)).to.not.be.reverted

    // register charlie
    const { proof: proofC, registerParams: registerParamsC } = await prepareRegister(
      charliePrivKey,
      charliePubKey,
    )
    await expect(privateETH.connect(charlie).register(registerParamsC, proofC.proof)).to.not.be
      .reverted

    // alice wrap ETH -> pETH
    const {
      newEncryptedBalance: balanceAlice2,
      newEncryptedSecret: secretAlice2,
      proof: wrapProofA,
      wrapParams: wrapParamsA,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('2').toString(),
      balanceAlice,
      secretAlice,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParamsA, wrapProofA.proof, { value: ethers.utils.parseEther('2') }),
    ).to.not.be.reverted

    // send funds from alice to bob
    const {
      newEncryptedBalance: balanceAlice3,
      newEncryptedSecret: secretAlice3,
      proof: proofSend,
      sendParams: sendParamsSend,
    } = await prepareSend(
      alice.address,
      bob.address,
      balanceAlice2,
      secretAlice2,
      ethers.utils.parseEther('1').toString(),
      alicePrivKey,
      bobPubKey,
      false,
    )
    await expect(privateETH.connect(alice).send(sendParamsSend, proofSend.proof)).to.not.be.reverted

    // send funds from alice to charlie
    const { proof: proofSend2, sendParams: sendParamsSend2 } = await prepareSend(
      alice.address,
      charlie.address,
      balanceAlice3,
      secretAlice3,
      ethers.utils.parseEther('1').toString(),
      alicePrivKey,
      charliePubKey,
      false,
    )
    await expect(privateETH.connect(alice).send(sendParamsSend2, proofSend2.proof)).to.not.be
      .reverted
  })

  it('send(): should revert for unregistered sender', async () => {
    const { encryptedBalance, encryptedSecret } = await prepareRegister(alicePrivKey, alicePubKey)
    const { newEncryptedBalance, newEncryptedSecret } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalance,
      encryptedSecret,
    )

    // send funds from alice to bob
    const { proof, sendParams } = await prepareSend(
      alice.address,
      bob.address,
      newEncryptedBalance,
      newEncryptedSecret,
      ethers.utils.parseEther('1').toString(),
      alicePrivKey,
      bobPubKey,
      false,
    )
    await expect(privateETH.connect(alice).send(sendParams, proof.proof)).to.be.revertedWith(
      'UnregisteredUser',
    )
  })

  it('send(): should revert for unregistered recipient if not using admin fallback', async () => {
    // register alice
    const {
      encryptedBalance,
      encryptedSecret,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    const { newEncryptedBalance, newEncryptedSecret } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalance,
      encryptedSecret,
    )

    // send funds from alice to bob
    const { proof, sendParams } = await prepareSend(
      alice.address,
      bob.address,
      newEncryptedBalance,
      newEncryptedSecret,
      ethers.utils.parseEther('1').toString(),
      alicePrivKey,
      bobPubKey,
      false,
    )
    await expect(privateETH.connect(alice).send(sendParams, proof.proof)).to.be.revertedWith(
      'UnregisteredUser',
    )
  })

  it('send(): should revert if recipient is sender', async () => {
    // register alice
    const {
      encryptedBalance,
      encryptedSecret,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance,
      newEncryptedSecret,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalance,
      encryptedSecret,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // send funds from alice to alice
    const { proof, sendParams } = await prepareSend(
      alice.address,
      alice.address,
      newEncryptedBalance,
      newEncryptedSecret,
      ethers.utils.parseEther('1').toString(),
      alicePrivKey,
      bobPubKey,
      false,
    )
    await expect(privateETH.connect(alice).send(sendParams, proof.proof)).to.be.revertedWith(
      'RecipientIsSender',
    )
  })

  it('send(): should revert for zero amount', async () => {
    // register alice
    const {
      encryptedBalance,
      encryptedSecret,
      proof: sendProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, sendProofA.proof)).to.not.be
      .reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance,
      newEncryptedSecret,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalance,
      encryptedSecret,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // generate send proof - should fail due to zero amount check in circuit
    // suppress error output
    const originalConsoleError = console.error
    console.error = () => {}
    let error: Error | null = null
    try {
      await prepareSend(
        alice.address,
        bob.address,
        newEncryptedBalance,
        newEncryptedSecret,
        ethers.utils.parseEther('0').toString(), // pass 0
        alicePrivKey,
        bobPubKey,
        false,
      )
    } catch (err) {
      error = err as Error
    } finally {
      console.error = originalConsoleError // restore console error
    }
    expect(error).to.not.be.null
  })

  it('send(): should revert for duplicate commitment or existing send request', async () => {
    // register alice
    const {
      encryptedBalance,
      encryptedSecret,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // register bob
    const { proof: registerProofB, registerParams: registerParamsB } = await prepareRegister(
      bobPrivKey,
      bobPubKey,
    )
    await expect(privateETH.connect(bob).register(registerParamsB, registerProofB.proof)).to.not.be
      .reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance,
      newEncryptedSecret,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('2').toString(),
      encryptedBalance,
      encryptedSecret,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('2') }),
    ).to.not.be.reverted

    // send funds from alice to bob
    const { proof: sendProof, sendParams } = await prepareSend(
      alice.address,
      bob.address,
      newEncryptedBalance,
      newEncryptedSecret,
      ethers.utils.parseEther('1').toString(),
      alicePrivKey,
      bobPubKey,
      false,
    )
    await expect(privateETH.connect(alice).send(sendParams, sendProof.proof)).to.not.be.reverted

    // send again
    await expect(privateETH.connect(alice).send(sendParams, sendProof.proof)).to.be.revertedWith(
      'DuplicateCommitment',
    )

    // build 2nd send request
    const { proof: sendProof2, sendParams: sendParams2 } = await prepareSend(
      alice.address,
      bob.address,
      newEncryptedBalance,
      newEncryptedSecret,
      ethers.utils.parseEther('2').toString(),
      alicePrivKey,
      bobPubKey,
      false,
    )
    await expect(privateETH.connect(alice).send(sendParams2, sendProof2.proof)).to.be.revertedWith(
      'ExistingSendRequest',
    )
  })

  it('send(): should revert for invalid proof or inputs', async () => {
    // register alice
    const {
      encryptedBalance,
      encryptedSecret,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // register bob
    const { proof: registerProofB, registerParams: registerParamsB } = await prepareRegister(
      bobPrivKey,
      bobPubKey,
    )
    await expect(privateETH.connect(bob).register(registerParamsB, registerProofB.proof)).to.not.be
      .reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance,
      newEncryptedSecret,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalance,
      encryptedSecret,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // generate send proof
    const { proof: sendProof, sendParams } = await prepareSend(
      alice.address,
      bob.address,
      newEncryptedBalance,
      newEncryptedSecret,
      ethers.utils.parseEther('1').toString(),
      alicePrivKey,
      bobPubKey,
      false,
    )

    // send with incorrect commitment
    await expect(
      privateETH
        .connect(alice)
        .send({ ...sendParams, commitment: bigintToHex(1n) }, sendProof.proof),
    ).to.be.revertedWith('InvalidProof')

    // send with incorrect encrypted balance
    await expect(
      privateETH
        .connect(alice)
        .send({ ...sendParams, newEncryptedBalance: bigintToHex(1n) }, sendProof.proof),
    ).to.be.revertedWith('InvalidProof')

    // send with incorrect new encrypted secret
    await expect(
      privateETH
        .connect(alice)
        .send({ ...sendParams, newEncryptedSecret: bigintToHex(1n) }, sendProof.proof),
    ).to.be.revertedWith('InvalidProof')

    // send with incorrect encrypted amount
    await expect(
      privateETH
        .connect(alice)
        .send({ ...sendParams, encryptedAmount: bigintToHex(1n) }, sendProof.proof),
    ).to.be.revertedWith('InvalidProof')

    // send with incorrect encrypted nullifier
    await expect(
      privateETH
        .connect(alice)
        .send({ ...sendParams, encryptedNullifier: bigintToHex(1n) }, sendProof.proof),
    ).to.be.revertedWith('InvalidProof')

    // send with tampered proof
    await expect(
      privateETH
        .connect(alice)
        .send(sendParams, { ...sendProof.proof, pA: [bigintToHex(1n), bigintToHex(2n)] }),
    ).to.be.revertedWith('InvalidProof')
  })

  it('accept(): should accept send request and emit events for registered user', async () => {
    // register alice
    const {
      encryptedBalance: encryptedBalanceA,
      encryptedSecret: encryptedSecretA,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // register bob
    const {
      encryptedBalance: encryptedBalanceB,
      encryptedSecret: encryptedSecretB,
      proof: registerProofB,
      registerParams: registerParamsB,
    } = await prepareRegister(bobPrivKey, bobPubKey)
    await expect(privateETH.connect(bob).register(registerParamsB, registerProofB.proof)).to.not.be
      .reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      newEncryptedSecret: encryptedSecretA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA,
      encryptedSecretA,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // send funds from alice to bob
    const {
      proof: sendProof,
      sendParams,
      commitment,
      encryptedAmount,
      encryptedNullifier,
    } = await prepareSend(
      alice.address,
      bob.address,
      encryptedBalanceA2,
      encryptedSecretA2,
      ethers.utils.parseEther('1').toString(),
      alicePrivKey,
      bobPubKey,
      false,
    )
    await expect(privateETH.connect(alice).send(sendParams, sendProof.proof)).to.not.be.reverted

    // cache state
    const aliceEncryptedBalanceBefore = await privateETH.encryptedBalances(alice.address)

    // accept send request
    const {
      proof: acceptProof,
      acceptParams,
      newEncryptedBalance: encryptedBalanceB2,
      newEncryptedSecret: encryptedSecretB2,
    } = await prepareAccept(
      alice.address,
      bob.address,
      commitment,
      encryptedBalanceB,
      encryptedSecretB,
      encryptedAmount,
      encryptedNullifier,
      alicePubKey,
      bobPrivKey,
    )
    const tx = await privateETH.connect(bob).accept(acceptParams, acceptProof.proof)
    const receipt = await tx.wait()

    // check state
    const contractEncryptedBalance = await privateETH.encryptedBalances(bob.address)
    const decryptedSecret = await decryptSelf(encryptedSecretB2, bobPrivKey)
    const { input0: decryptedBalance } = await decryptSelfPacked(
      BigInt(contractEncryptedBalance),
      decryptedSecret,
    )
    expect(decryptedBalance.toString()).to.equal(ethers.utils.parseEther('1').toString())
    const contractPendingCommitments = await privateETH.pendingCommitments(
      alice.address,
      bob.address,
    )
    expect(contractPendingCommitments).to.equal(bigintToHex(0n))
    const isCommitmentSpent = await privateETH.spentCommitments(bigintToHex(commitment))
    expect(isCommitmentSpent).to.equal(true)
    const aliceEncryptedBalanceAfter = await privateETH.encryptedBalances(alice.address)
    expect(aliceEncryptedBalanceAfter).to.equal(aliceEncryptedBalanceBefore)

    // check events
    const acceptEvt = receipt.events[0]
    expect(acceptEvt.event).to.equal('Accept')
    expect(acceptEvt.args.sender).to.equal(alice.address)
    expect(acceptEvt.args.recipient).to.equal(bob.address)
    expect(acceptEvt.args.commitment).to.equal(bigintToHex(commitment))

    const encryptedBalanceEvt = receipt.events[1]
    expect(encryptedBalanceEvt.event).to.equal('EncryptedBalance')
    expect(encryptedBalanceEvt.args.user).to.equal(bob.address)
    expect(encryptedBalanceEvt.args.encryptedBalance).to.equal(bigintToHex(encryptedBalanceB2))
  })

  it('accept(): should be able to accept even if registered after send request', async () => {
    // register alice
    const {
      encryptedBalance: encryptedBalanceA,
      encryptedSecret: encryptedSecretA,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      newEncryptedSecret: encryptedSecretA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA,
      encryptedSecretA,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // send funds from alice to bob
    const {
      proof: sendProof,
      sendParams,
      commitment,
    } = await prepareSend(
      alice.address,
      bob.address,
      encryptedBalanceA2,
      encryptedSecretA2,
      ethers.utils.parseEther('1').toString(),
      alicePrivKey,
      adminPubKey, // use admin pubkey as fallback
      true,
    )
    const sendTx = await privateETH.connect(alice).send(sendParams, sendProof.proof)
    const sendReceipt = await sendTx.wait()

    // admin decrypts data and re-encrypts it for bob
    const decryptedNullifier = await decryptECDH(
      BigInt(sendReceipt.events[0].args.encryptedNullifier),
      adminPrivKey,
      alicePubKey,
    )
    const encryptedNullifier = await encryptECDH(decryptedNullifier, adminPrivKey, bobPubKey)

    // register bob
    const {
      encryptedBalance: encryptedBalanceB,
      encryptedSecret: encryptedSecretB,
      proof: registerProofB,
      registerParams: registerParamsB,
    } = await prepareRegister(bobPrivKey, bobPubKey)
    await expect(privateETH.connect(bob).register(registerParamsB, registerProofB.proof)).to.not.be
      .reverted

    // accept send request
    const { proof: acceptProof, acceptParams } = await prepareAccept(
      alice.address,
      bob.address,
      commitment,
      encryptedBalanceB,
      encryptedSecretB,
      BigInt(sendReceipt.events[0].args.encryptedAmount),
      encryptedNullifier,
      adminPubKey, // pass admin pubkey to decrypt
      bobPrivKey,
    )
    await expect(privateETH.connect(bob).accept(acceptParams, acceptProof.proof)).to.not.be.reverted
  })

  it('accept(): should revert for non-existent commitment', async () => {
    // register bob
    const { proof: registerProofB, registerParams: registerParamsB } = await prepareRegister(
      bobPrivKey,
      bobPubKey,
    )
    await expect(privateETH.connect(bob).register(registerParamsB, registerProofB.proof)).to.not.be
      .reverted

    // encrypt data with own key
    const nullifier = await generateNullifier()
    const amount = 1n
    const commitment = poseidon.hash([
      BigInt(alice.address),
      BigInt(bob.address),
      amount,
      nullifier,
    ])
    // swap privkey and pubkey - should still be valid and derive same nullifier
    const encryptedNullifier = await encryptECDH(nullifier, bobPrivKey, alicePubKey)
    const encryptedAmount = await encryptSelfPacked(amount, nullifier, nullifier)

    // new secret and encrypted balance
    const newSecret = await generateSecret()
    const newEncryptedBalance = await encryptSelfPacked(amount, newSecret, newSecret)
    const newEncryptedSecret = await encryptSelf(newSecret, bobPrivKey)

    // try accept send request
    const { proof: acceptProof, acceptParams } = await prepareAccept(
      alice.address,
      bob.address,
      commitment,
      newEncryptedBalance,
      newEncryptedSecret,
      encryptedAmount,
      encryptedNullifier,
      alicePubKey,
      bobPrivKey,
    )
    await expect(
      privateETH.connect(bob).accept(acceptParams, acceptProof.proof),
    ).to.be.revertedWith('NoPendingCommitment')
  })

  it('accept(): should revert for double spend', async () => {
    // register alice
    const {
      encryptedBalance: encryptedBalanceA,
      encryptedSecret: encryptedSecretA,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // register bob
    const {
      encryptedBalance: encryptedBalanceB,
      encryptedSecret: encryptedSecretB,
      proof: registerProofB,
      registerParams: registerParamsB,
    } = await prepareRegister(bobPrivKey, bobPubKey)
    await expect(privateETH.connect(bob).register(registerParamsB, registerProofB.proof)).to.not.be
      .reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      newEncryptedSecret: encryptedSecretA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA,
      encryptedSecretA,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // send funds from alice to bob
    const {
      proof: sendProof,
      sendParams,
      commitment,
      encryptedAmount,
      encryptedNullifier,
    } = await prepareSend(
      alice.address,
      bob.address,
      encryptedBalanceA2,
      encryptedSecretA2,
      ethers.utils.parseEther('1').toString(),
      alicePrivKey,
      bobPubKey,
      false,
    )
    await expect(privateETH.connect(alice).send(sendParams, sendProof.proof)).to.not.be.reverted

    // accept send request
    const { proof: acceptProof, acceptParams } = await prepareAccept(
      alice.address,
      bob.address,
      commitment,
      encryptedBalanceB,
      encryptedSecretB,
      encryptedAmount,
      encryptedNullifier,
      alicePubKey,
      bobPrivKey,
    )
    await expect(privateETH.connect(bob).accept(acceptParams, acceptProof.proof)).to.not.be.reverted

    // double spend
    await expect(
      privateETH.connect(bob).accept(acceptParams, acceptProof.proof),
    ).to.be.revertedWith('NoPendingCommitment')
  })

  it('accept(): should revert for invalid proof or inputs', async () => {
    // register alice
    const {
      encryptedBalance: encryptedBalanceA,
      encryptedSecret: encryptedSecretA,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // register bob
    const {
      encryptedBalance: encryptedBalanceB,
      encryptedSecret: encryptedSecretB,
      proof: registerProofB,
      registerParams: registerParamsB,
    } = await prepareRegister(bobPrivKey, bobPubKey)
    await expect(privateETH.connect(bob).register(registerParamsB, registerProofB.proof)).to.not.be
      .reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      newEncryptedSecret: encryptedSecretA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA,
      encryptedSecretA,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // send funds from alice to bob
    const {
      proof: sendProof,
      sendParams,
      commitment,
      encryptedAmount,
      encryptedNullifier,
    } = await prepareSend(
      alice.address,
      bob.address,
      encryptedBalanceA2,
      encryptedSecretA2,
      ethers.utils.parseEther('1').toString(),
      alicePrivKey,
      bobPubKey,
      false,
    )
    await expect(privateETH.connect(alice).send(sendParams, sendProof.proof)).to.not.be.reverted

    // accept send request
    const { proof: acceptProof, acceptParams } = await prepareAccept(
      alice.address,
      bob.address,
      commitment,
      encryptedBalanceB,
      encryptedSecretB,
      encryptedAmount,
      encryptedNullifier,
      alicePubKey,
      bobPrivKey,
    )

    // accept with wrong encrypted balance
    await expect(
      privateETH
        .connect(bob)
        .accept({ ...acceptParams, newEncryptedBalance: bigintToHex(1n) }, acceptProof.proof),
    ).to.be.revertedWith('InvalidProof')

    // accept with wrong encrypted secret
    await expect(
      privateETH
        .connect(bob)
        .accept({ ...acceptParams, newEncryptedSecret: bigintToHex(1n) }, acceptProof.proof),
    ).to.be.revertedWith('InvalidProof')

    // accept with wrong proof
    await expect(
      privateETH
        .connect(bob)
        .accept(acceptParams, { ...acceptProof.proof, pA: [bigintToHex(1n), bigintToHex(2n)] }),
    ).to.be.revertedWith('InvalidProof')
  })

  it('cancel(): should cancel send request and emit events', async () => {
    // register alice
    const {
      encryptedBalance: encryptedBalanceA,
      encryptedSecret: encryptedSecretA,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // register bob
    const {
      encryptedBalance: encryptedBalanceB,
      encryptedSecret: encryptedSecretB,
      proof: registerProofB,
      registerParams: registerParamsB,
    } = await prepareRegister(bobPrivKey, bobPubKey)
    await expect(privateETH.connect(bob).register(registerParamsB, registerProofB.proof)).to.not.be
      .reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      newEncryptedSecret: encryptedSecretA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA,
      encryptedSecretA,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // send funds from alice to bob
    const {
      proof: sendProof,
      sendParams,
      commitment,
      newEncryptedBalance: encryptedBalanceA3,
      newEncryptedSecret: encryptedSecretA3,
      encryptedAmount,
      encryptedNullifier,
    } = await prepareSend(
      alice.address,
      bob.address,
      encryptedBalanceA2,
      encryptedSecretA2,
      ethers.utils.parseEther('1').toString(),
      alicePrivKey,
      bobPubKey,
      false,
    )
    await expect(privateETH.connect(alice).send(sendParams, sendProof.proof)).to.not.be.reverted

    // cancel send request
    const {
      proof: cancelProof,
      cancelParams,
      newEncryptedBalance: encryptedBalanceA4,
      newEncryptedSecret: encryptedSecretA4,
    } = await prepareCancel(
      alice.address,
      bob.address,
      commitment,
      encryptedBalanceA3,
      encryptedSecretA3,
      encryptedAmount,
      encryptedNullifier,
      alicePrivKey,
      bobPubKey,
    )
    const tx = await privateETH.connect(alice).cancel(cancelParams, cancelProof.proof)
    const receipt = await tx.wait()

    // check state
    const encryptedBalance = await privateETH.encryptedBalances(alice.address)
    expect(encryptedBalance).to.equal(bigintToHex(encryptedBalanceA4))
    const secret = await decryptSelf(BigInt(encryptedSecretA4), alicePrivKey)
    const { input0: balance } = await decryptSelfPacked(BigInt(encryptedBalance), secret)
    expect(balance.toString()).to.equal(ethers.utils.parseEther('1').toString())
    const pendingCommitment = await privateETH.pendingCommitments(alice.address, bob.address)
    expect(pendingCommitment).to.equal(padHex('0x0'))

    // check events
    const cancelEvt = receipt.events[0]
    expect(cancelEvt.event).to.equal('Cancel')
    expect(cancelEvt.args.sender).to.equal(alice.address)
    expect(cancelEvt.args.recipient).to.equal(bob.address)
    expect(cancelEvt.args.commitment).to.equal(bigintToHex(commitment))

    const encryptedBalanceEvt = receipt.events[1]
    expect(encryptedBalanceEvt.event).to.equal('EncryptedBalance')
    expect(encryptedBalanceEvt.args.user).to.equal(alice.address)
    expect(encryptedBalanceEvt.args.encryptedBalance).to.equal(bigintToHex(encryptedBalanceA4))
  })

  it('cancel(): should revert if no pending commitment', async () => {
    await expect(
      privateETH.connect(alice).cancel(
        {
          recipient: bob.address,
          newEncryptedBalance: bigintToHex(1n),
          newEncryptedSecret: bigintToHex(1n),
        },
        mockProof,
      ),
    ).to.be.revertedWith('NoPendingCommitment')
  })

  it('cancel(): should revert for invalid proof or inputs', async () => {
    // register alice
    const {
      encryptedBalance: encryptedBalanceA,
      encryptedSecret: encryptedSecretA,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // register bob
    const { proof: registerProofB, registerParams: registerParamsB } = await prepareRegister(
      bobPrivKey,
      bobPubKey,
    )
    await expect(privateETH.connect(bob).register(registerParamsB, registerProofB.proof)).to.not.be
      .reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      newEncryptedSecret: encryptedSecretA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA,
      encryptedSecretA,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // send funds from alice to bob
    const {
      proof: sendProof,
      sendParams,
      commitment,
      newEncryptedBalance: encryptedBalanceA3,
      newEncryptedSecret: encryptedSecretA3,
      encryptedAmount,
      encryptedNullifier,
    } = await prepareSend(
      alice.address,
      bob.address,
      encryptedBalanceA2,
      encryptedSecretA2,
      ethers.utils.parseEther('1').toString(),
      alicePrivKey,
      bobPubKey,
      false,
    )
    await expect(privateETH.connect(alice).send(sendParams, sendProof.proof)).to.not.be.reverted

    // cancel send request
    const {
      proof: cancelProof,
      cancelParams,
      newEncryptedBalance: encryptedBalanceA4,
      newEncryptedSecret: encryptedSecretA4,
    } = await prepareCancel(
      alice.address,
      bob.address,
      commitment,
      encryptedBalanceA3,
      encryptedSecretA3,
      encryptedAmount,
      encryptedNullifier,
      alicePrivKey,
      bobPubKey,
    )

    // cancel with wrong encrypted balance
    await expect(
      privateETH
        .connect(alice)
        .cancel({ ...cancelParams, newEncryptedBalance: bigintToHex(1n) }, cancelProof.proof),
    ).to.be.revertedWith('InvalidProof')

    // cancel with wrong encrypted secret
    await expect(
      privateETH
        .connect(alice)
        .cancel({ ...cancelParams, newEncryptedSecret: bigintToHex(1n) }, cancelProof.proof),
    ).to.be.revertedWith('InvalidProof')

    // cancel with wrong proof
    await expect(
      privateETH
        .connect(alice)
        .cancel(cancelParams, { ...cancelProof.proof, pA: [bigintToHex(1n), bigintToHex(2n)] }),
    ).to.be.revertedWith('InvalidProof')
  })

  it('unwrap(): should unwrap funds and emit events', async () => {
    // register alice
    const {
      encryptedBalance: encryptedBalanceA,
      encryptedSecret: encryptedSecretA,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // register bob
    const {
      encryptedBalance: encryptedBalanceB,
      encryptedSecret: encryptedSecretB,
      proof: registerProofB,
      registerParams: registerParamsB,
    } = await prepareRegister(bobPrivKey, bobPubKey)
    await expect(privateETH.connect(bob).register(registerParamsB, registerProofB.proof)).to.not.be
      .reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      newEncryptedSecret: encryptedSecretA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA,
      encryptedSecretA,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // send funds from alice to bob
    const {
      proof: sendProof,
      sendParams,
      commitment,
      encryptedAmount,
      encryptedNullifier,
    } = await prepareSend(
      alice.address,
      bob.address,
      encryptedBalanceA2,
      encryptedSecretA2,
      ethers.utils.parseEther('1').toString(),
      alicePrivKey,
      bobPubKey,
      false,
    )
    await expect(privateETH.connect(alice).send(sendParams, sendProof.proof)).to.not.be.reverted

    // accept send request
    const {
      proof: acceptProof,
      acceptParams,
      newEncryptedBalance: encryptedBalanceB2,
      newEncryptedSecret: encryptedSecretB2,
    } = await prepareAccept(
      alice.address,
      bob.address,
      commitment,
      encryptedBalanceB,
      encryptedSecretB,
      encryptedAmount,
      encryptedNullifier,
      alicePubKey,
      bobPrivKey,
    )
    await expect(privateETH.connect(bob).accept(acceptParams, acceptProof.proof)).to.not.be.reverted

    // cache state
    const bobBalanceBefore = await ethers.provider.getBalance(bob.address)
    const contractBalanceBefore = await ethers.provider.getBalance(privateETH.address)
    const adminBalanceBefore = await ethers.provider.getBalance(admin.address)

    // unwrap funds
    const {
      proof: unwrapProof,
      unwrapParams,
      newEncryptedBalance: encryptedBalanceB3,
      newEncryptedSecret: encryptedSecretB3,
    } = await prepareUnwrap(
      bobPrivKey,
      bob.address,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceB2,
      encryptedSecretB2,
    )
    const tx = await privateETH.connect(bob).unwrap(unwrapParams, unwrapProof.proof)
    const receipt = await tx.wait()

    // check state
    expect(await privateETH.encryptedBalances(bob.address)).to.equal(
      bigintToHex(encryptedBalanceB3),
    )
    const secret = await decryptSelf(BigInt(encryptedSecretB3), bobPrivKey)
    const { input0: balance } = await decryptSelfPacked(BigInt(encryptedBalanceB3), secret)
    expect(balance.toString()).to.equal('0')

    // check balances
    const gasFee = receipt.gasUsed.mul(receipt.effectiveGasPrice)
    const bobBalanceAfter = await ethers.provider.getBalance(bob.address)
    const contractBalanceAfter = await ethers.provider.getBalance(privateETH.address)
    expect(bobBalanceAfter).to.equal(
      bobBalanceBefore.add(ethers.utils.parseEther('0.997')).sub(gasFee),
    )
    expect(contractBalanceAfter).to.equal(contractBalanceBefore.sub(ethers.utils.parseEther('1')))
    const adminBalanceAfter = await ethers.provider.getBalance(admin.address)
    expect(adminBalanceAfter).to.equal(adminBalanceBefore.add(ethers.utils.parseEther('0.003')))

    // check events
    const unwrapEvt = receipt.events[0]
    expect(unwrapEvt.event).to.equal('Unwrap')
    expect(unwrapEvt.args.user).to.equal(bob.address)
    expect(unwrapEvt.args.recipient).to.equal(bob.address)
    expect(unwrapEvt.args.amount).to.equal(ethers.utils.parseEther('1').toString())
    expect(unwrapEvt.args.fee).to.equal(ethers.utils.parseEther('0.003').toString())
  })

  it('unwrap(): should unwrap to unregistered recipient', async () => {
    // register alice
    const {
      encryptedBalance: encryptedBalanceA,
      encryptedSecret: encryptedSecretA,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      newEncryptedSecret: encryptedSecretA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA,
      encryptedSecretA,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // cache state
    const aliceBalanceBefore = await ethers.provider.getBalance(alice.address)
    const contractBalanceBefore = await ethers.provider.getBalance(privateETH.address)
    const adminBalanceBefore = await ethers.provider.getBalance(admin.address)
    const bobBalanceBefore = await ethers.provider.getBalance(bob.address)

    // unwrap to bob
    const { proof: unwrapProof, unwrapParams } = await prepareUnwrap(
      alicePrivKey,
      bob.address,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA2,
      encryptedSecretA2,
    )
    const tx = await privateETH.connect(alice).unwrap(unwrapParams, unwrapProof.proof)
    const receipt = await tx.wait()

    // check balances
    const aliceBalanceAfter = await ethers.provider.getBalance(alice.address)
    const contractBalanceAfter = await ethers.provider.getBalance(privateETH.address)
    const bobBalanceAfter = await ethers.provider.getBalance(bob.address)
    const adminBalanceAfter = await ethers.provider.getBalance(admin.address)
    const gasFee = receipt.gasUsed.mul(receipt.effectiveGasPrice)
    expect(aliceBalanceAfter).to.equal(aliceBalanceBefore.sub(gasFee))
    expect(contractBalanceAfter).to.equal(contractBalanceBefore.sub(ethers.utils.parseEther('1')))
    expect(bobBalanceAfter).to.equal(bobBalanceBefore.add(ethers.utils.parseEther('0.997')))
    expect(adminBalanceAfter).to.equal(adminBalanceBefore.add(ethers.utils.parseEther('0.003')))
  })

  it('unwrap(): should work if fee is zero', async () => {
    // set withdraw fee to 0
    await expect(privateETH.connect(admin).setWithdrawFee(0)).to.not.be.reverted

    // register alice
    const {
      encryptedBalance: encryptedBalanceA,
      encryptedSecret: encryptedSecretA,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      newEncryptedSecret: encryptedSecretA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA,
      encryptedSecretA,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // cache state
    const aliceBalanceBefore = await ethers.provider.getBalance(alice.address)
    const contractBalanceBefore = await ethers.provider.getBalance(privateETH.address)
    const bobBalanceBefore = await ethers.provider.getBalance(bob.address)

    // unwrap to bob
    const { proof: unwrapProof, unwrapParams } = await prepareUnwrap(
      alicePrivKey,
      bob.address,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA2,
      encryptedSecretA2,
    )
    const tx = await privateETH.connect(alice).unwrap(unwrapParams, unwrapProof.proof)
    const receipt = await tx.wait()

    // check balances
    const aliceBalanceAfter = await ethers.provider.getBalance(alice.address)
    const contractBalanceAfter = await ethers.provider.getBalance(privateETH.address)
    const bobBalanceAfter = await ethers.provider.getBalance(bob.address)
    const gasFee = receipt.gasUsed.mul(receipt.effectiveGasPrice)
    expect(aliceBalanceAfter).to.equal(aliceBalanceBefore.sub(gasFee))
    expect(contractBalanceAfter).to.equal(contractBalanceBefore.sub(ethers.utils.parseEther('1')))
    expect(bobBalanceAfter).to.equal(bobBalanceBefore.add(ethers.utils.parseEther('1')))
  })

  it('unwrap(): should revert if amount is zero', async () => {
    // register alice
    const {
      encryptedBalance: encryptedBalanceA,
      encryptedSecret: encryptedSecretA,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      newEncryptedSecret: encryptedSecretA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA,
      encryptedSecretA,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // prepare proof fails
    const originalConsoleError = console.error
    console.error = () => {}
    let error: Error | null = null
    try {
      await prepareUnwrap(
        alicePrivKey,
        bob.address,
        ethers.utils.parseEther('0').toString(),
        encryptedBalanceA2,
        encryptedSecretA2,
      )
    } catch (err) {
      error = err as Error
    } finally {
      console.error = originalConsoleError // restore console error
    }
    expect(error).to.not.be.null

    // on-chain call fails
    const { proof: unwrapProof, unwrapParams } = await prepareUnwrap(
      alicePrivKey,
      bob.address,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA2,
      encryptedSecretA2,
    )
    await expect(
      privateETH
        .connect(alice)
        .unwrap(
          { ...unwrapParams, amount: ethers.utils.parseEther('0').toString() },
          unwrapProof.proof,
        ),
    ).to.be.revertedWith('AmountZero')
  })

  it('unwrap(): should revert if sender is unregistered', async () => {
    await expect(
      privateETH.connect(alice).unwrap(
        {
          amount: ethers.utils.parseEther('1').toString(),
          recipient: alice.address,
          newEncryptedBalance: bigintToHex(1n),
          newEncryptedSecret: bigintToHex(2n),
        },
        mockProof,
      ),
    ).to.be.revertedWith('UnregisteredUser')
  })

  it('unwrap(): should revert if amount is greater than balance', async () => {
    // register alice
    const {
      encryptedBalance: encryptedBalanceA,
      encryptedSecret: encryptedSecretA,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      newEncryptedSecret: encryptedSecretA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA,
      encryptedSecretA,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // generate proof should fail
    const originalConsoleError = console.error
    console.error = () => {}
    let error: Error | null = null
    try {
      await prepareUnwrap(
        alicePrivKey,
        alice.address,
        ethers.utils.parseEther('2').toString(),
        encryptedBalanceA2,
        encryptedSecretA2,
      )
    } catch (err) {
      error = err as Error
    } finally {
      console.error = originalConsoleError // restore console error
    }
    expect(error).to.not.be.null

    // on-chain call should fail
    const { proof: unwrapProof, unwrapParams } = await prepareUnwrap(
      alicePrivKey,
      alice.address,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA2,
      encryptedSecretA2,
    )
    await expect(
      privateETH
        .connect(alice)
        .unwrap(
          { ...unwrapParams, amount: ethers.utils.parseEther('2').toString() },
          unwrapProof.proof,
        ),
    ).to.be.revertedWith('InvalidProof')
  })

  it('unwrap(): should revert if proof is invalid', async () => {
    // register alice
    const {
      encryptedBalance: encryptedBalanceA,
      encryptedSecret: encryptedSecretA,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      newEncryptedSecret: encryptedSecretA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA,
      encryptedSecretA,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // unwrap funds
    const { proof: unwrapProof, unwrapParams } = await prepareUnwrap(
      alicePrivKey,
      alice.address,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA2,
      encryptedSecretA2,
    )

    // unwrap with wrong encrypted balance
    await expect(
      privateETH
        .connect(alice)
        .unwrap({ ...unwrapParams, newEncryptedBalance: bigintToHex(1n) }, unwrapProof.proof),
    ).to.be.revertedWith('InvalidProof')

    // unwrap with wrong encrypted secret
    await expect(
      privateETH
        .connect(alice)
        .unwrap({ ...unwrapParams, newEncryptedSecret: bigintToHex(1n) }, unwrapProof.proof),
    ).to.be.revertedWith('InvalidProof')

    // unwrap with wrong proof
    await expect(
      privateETH
        .connect(alice)
        .unwrap(unwrapParams, { ...unwrapProof.proof, pA: [bigintToHex(1n), bigintToHex(2n)] }),
    ).to.be.revertedWith('InvalidProof')
  })

  it('reveal(): should reveal balance via emitted event', async () => {
    // register alice
    const {
      encryptedBalance: encryptedBalanceA,
      encryptedSecret: encryptedSecretA,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      newEncryptedSecret: encryptedSecretA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA,
      encryptedSecretA,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // reveal balance
    const { proof: revealProof, balance } = await prepareReveal(
      alicePrivKey,
      encryptedBalanceA2,
      encryptedSecretA2,
    )
    const tx = await privateETH.connect(alice).reveal(balance, revealProof.proof)
    const receipt = await tx.wait()

    // check event
    const revealEvt = receipt.events[0]
    expect(revealEvt.event).to.equal('Reveal')
    expect(revealEvt.args.user).to.equal(alice.address)
    expect(revealEvt.args.amount).to.equal(ethers.utils.parseEther('1').toString())
  })

  it('reveal(): should reveal balance even if 0', async () => {
    // register alice
    const {
      encryptedBalance,
      encryptedSecret,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // reveal balance
    const { proof: revealProof, balance } = await prepareReveal(
      alicePrivKey,
      encryptedBalance,
      encryptedSecret,
    )
    const tx = await privateETH.connect(alice).reveal(balance, revealProof.proof)
    const receipt = await tx.wait()

    // check event
    const revealEvt = receipt.events[0]
    expect(revealEvt.event).to.equal('Reveal')
    expect(revealEvt.args.user).to.equal(alice.address)
    expect(revealEvt.args.amount).to.equal(ethers.utils.parseEther('0').toString())
  })

  it('reveal(): should revert if sender is unregistered', async () => {
    const { encryptedBalance, encryptedSecret } = await prepareRegister(alicePrivKey, alicePubKey)

    // try reveal balance
    const { proof: revealProof, balance } = await prepareReveal(
      alicePrivKey,
      encryptedBalance,
      encryptedSecret,
    )
    await expect(privateETH.connect(alice).reveal(balance, revealProof.proof)).to.be.revertedWith(
      'UnregisteredUser',
    )
  })

  it('reveal(): should revert if params or proof are invalid', async () => {
    // register alice
    const {
      encryptedBalance,
      encryptedSecret,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // wrap ETH -> pETH
    const { proof: wrapProof, wrapParams } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalance,
      encryptedSecret,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // reveal with incorrect balance
    await expect(
      privateETH.connect(alice).reveal(bigintToHex(1n), wrapProof.proof),
    ).to.be.revertedWith('InvalidProof')

    // reveal with incorrect proof
    await expect(
      privateETH.connect(alice).reveal(ethers.utils.parseEther('1').toString(), {
        ...wrapProof.proof,
        pA: [bigintToHex(1n), bigintToHex(2n)],
      }),
    ).to.be.revertedWith('InvalidProof')
  })

  it('revealTo(): should reveal balance via emitted event', async () => {
    // register alice
    const {
      encryptedBalance: encryptedBalanceA,
      encryptedSecret: encryptedSecretA,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // register bob
    const { proof: registerProofB, registerParams: registerParamsB } = await prepareRegister(
      bobPrivKey,
      bobPubKey,
    )
    await expect(privateETH.connect(bob).register(registerParamsB, registerProofB.proof)).to.not.be
      .reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      newEncryptedSecret: encryptedSecretA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalanceA,
      encryptedSecretA,
    )
    await expect(
      privateETH
        .connect(alice)
        .wrap(wrapParams, wrapProof.proof, { value: ethers.utils.parseEther('1') }),
    ).to.not.be.reverted

    // reveal balance to bob
    const { proof, revealToParams, reencryptedSecret } = await prepareRevealTo(
      alicePrivKey,
      encryptedBalanceA2,
      encryptedSecretA2,
      bob.address,
      bobPubKey,
    )
    const tx = await privateETH.connect(alice).revealTo(revealToParams, proof.proof)
    const receipt = await tx.wait()

    // check event
    const revealToEvt = receipt.events[0]
    expect(revealToEvt.event).to.equal('RevealTo')
    expect(revealToEvt.args.user).to.equal(alice.address)
    expect(revealToEvt.args.viewer).to.equal(bob.address)
    expect(revealToEvt.args.encryptedBalance).to.equal(bigintToHex(encryptedBalanceA2))
    expect(revealToEvt.args.encryptedSecret).to.equal(bigintToHex(reencryptedSecret))

    // decrypt secret
    const decryptedSecret = await decryptECDH(reencryptedSecret, bobPrivKey, alicePubKey)
    const { input0: decryptedBalance } = await decryptSelfPacked(
      encryptedBalanceA2,
      decryptedSecret,
    )
    expect(decryptedBalance.toString()).to.equal(ethers.utils.parseEther('1').toString())
  })

  it('revealTo(): should reveal balance even if 0', async () => {
    // register alice
    const {
      encryptedBalance,
      encryptedSecret,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // register bob
    const { proof: registerProofB, registerParams: registerParamsB } = await prepareRegister(
      bobPrivKey,
      bobPubKey,
    )
    await expect(privateETH.connect(bob).register(registerParamsB, registerProofB.proof)).to.not.be
      .reverted

    // reveal balance to bob
    const { proof, revealToParams, reencryptedSecret } = await prepareRevealTo(
      alicePrivKey,
      encryptedBalance,
      encryptedSecret,
      bob.address,
      bobPubKey,
    )
    const tx = await privateETH.connect(alice).revealTo(revealToParams, proof.proof)
    const receipt = await tx.wait()

    // check event
    const revealToEvt = receipt.events[0]
    expect(revealToEvt.event).to.equal('RevealTo')
    expect(revealToEvt.args.user).to.equal(alice.address)
    expect(revealToEvt.args.viewer).to.equal(bob.address)
    expect(revealToEvt.args.encryptedBalance).to.equal(bigintToHex(encryptedBalance))
    expect(revealToEvt.args.encryptedSecret).to.equal(bigintToHex(reencryptedSecret))

    // decrypt secret
    const decryptedSecret = await decryptECDH(reencryptedSecret, bobPrivKey, alicePubKey)
    const { input0: decryptedBalance } = await decryptSelfPacked(encryptedBalance, decryptedSecret)
    expect(decryptedBalance.toString()).to.equal(ethers.utils.parseEther('0').toString())
  })

  it('revealTo(): should revert if sender is unregistered', async () => {
    const { encryptedBalance: encryptedBalanceA, encryptedSecret: encryptedSecretA } =
      await prepareRegister(alicePrivKey, alicePubKey)

    // register bob
    const { proof: registerProofB, registerParams: registerParamsB } = await prepareRegister(
      bobPrivKey,
      bobPubKey,
    )
    await expect(privateETH.connect(bob).register(registerParamsB, registerProofB.proof)).to.not.be
      .reverted

    // reveal balance to bob
    const { proof, revealToParams } = await prepareRevealTo(
      alicePrivKey,
      encryptedBalanceA,
      encryptedSecretA,
      bob.address,
      bobPubKey,
    )
    await expect(
      privateETH.connect(alice).revealTo(revealToParams, proof.proof),
    ).to.be.revertedWith('UnregisteredUser')
  })

  it('revealTo(): should revert if viewer is unregistered', async () => {
    // register alice
    const {
      encryptedBalance,
      encryptedSecret,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // reveal balance to bob
    const { proof, revealToParams, reencryptedSecret } = await prepareRevealTo(
      alicePrivKey,
      encryptedBalance,
      encryptedSecret,
      bob.address,
      bobPubKey,
    )
    await expect(
      privateETH.connect(alice).revealTo(revealToParams, proof.proof),
    ).to.be.revertedWith('UnregisteredUser')
  })

  it('revealTo(): should revert if params or proof is invalid', async () => {
    // register alice
    const {
      encryptedBalance,
      encryptedSecret,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // register bob
    const { proof: registerProofB, registerParams: registerParamsB } = await prepareRegister(
      bobPrivKey,
      bobPubKey,
    )
    await expect(privateETH.connect(bob).register(registerParamsB, registerProofB.proof)).to.not.be
      .reverted

    // prepare proof
    const { proof, revealToParams } = await prepareRevealTo(
      alicePrivKey,
      encryptedBalance,
      encryptedSecret,
      bob.address,
      bobPubKey,
    )

    // reveal with incorrect reencrypted secret
    await expect(
      privateETH
        .connect(alice)
        .revealTo({ ...revealToParams, reencryptedSecret: bigintToHex(1n) }, proof.proof),
    ).to.be.revertedWith('InvalidProof')

    // reveal with incorrect proof
    await expect(
      privateETH
        .connect(alice)
        .revealTo(revealToParams, { ...proof.proof, pA: [bigintToHex(1n), bigintToHex(2n)] }),
    ).to.be.revertedWith('InvalidProof')
  })

  it('setWithdrawFee(): should set withdraw fee and emit event', async () => {
    const newWithdrawFeeBps = 100
    const tx = await privateETH.connect(admin).setWithdrawFee(newWithdrawFeeBps)
    const receipt = await tx.wait()

    // check state
    const withdrawFeeBps = await privateETH.withdrawFeeBps()
    expect(withdrawFeeBps).to.equal(newWithdrawFeeBps)

    // check event
    const setWithdrawFeeEvt = receipt.events[0]
    expect(setWithdrawFeeEvt.event).to.equal('SetWithdrawFee')
    expect(setWithdrawFeeEvt.args.newWithdrawFeeBps).to.equal(newWithdrawFeeBps)
  })

  it('setWithdrawFee(): should be able to set fee to 0', async () => {
    const newWithdrawFeeBps = 0
    const tx = await privateETH.connect(admin).setWithdrawFee(newWithdrawFeeBps)
    const receipt = await tx.wait()

    // check state
    const withdrawFeeBps = await privateETH.withdrawFeeBps()
    expect(withdrawFeeBps).to.equal(newWithdrawFeeBps)

    // check event
    const setWithdrawFeeEvt = receipt.events[0]
    expect(setWithdrawFeeEvt.event).to.equal('SetWithdrawFee')
    expect(setWithdrawFeeEvt.args.newWithdrawFeeBps).to.equal(newWithdrawFeeBps)
  })

  it('setWithdrawFee(): should revert if fee is unchanged', async () => {
    await expect(privateETH.connect(admin).setWithdrawFee(WITHDRAW_FEE_BPS)).to.be.revertedWith(
      'FeeUnchanged',
    )
  })

  it('setWithdrawFee(): should revert if not admin', async () => {
    await expect(privateETH.connect(alice).setWithdrawFee(100)).to.be.revertedWith('NotAdmin')
  })

  it('setWithdrawFee(): should revert if fee is greater than 100%', async () => {
    const newWithdrawFeeBps = 10001
    await expect(privateETH.connect(admin).setWithdrawFee(newWithdrawFeeBps)).to.be.revertedWith(
      'InvalidFee',
    )
  })
})

///////////////////////////
// INTERNAL HELPERS
///////////////////////////

const prepareRegister = async (
  userPrivKey: bigint,
  userPubKey: PublicKey,
  startingBalance: bigint = 0n,
) => {
  // generate secret and encrypted balance
  const secret = await generateSecret()
  const encryptedSecret = await encryptSelf(secret, userPrivKey)
  const encryptedBalance = await encryptSelfPacked(startingBalance, secret, secret)

  // generate proof
  const rawInputs = {
    encryptedBalance,
    encryptedSecret,
    publicKeyX: userPubKey.x,
    publicKeyY: userPubKey.y,
    secret,
    privateKey: userPrivKey,
  }
  const input = utils.stringifyBigInts(rawInputs)
  const proofData = await generateProof('registerVerifier', input)
  const proof = toSolidityInputProof(proofData)

  // register user
  const registerParams = {
    publicKey: toSolidityInputKeypair(userPubKey),
    encryptedBalance: bigintToHex(encryptedBalance),
    encryptedSecret: bigintToHex(encryptedSecret),
  }

  return { secret, encryptedBalance, encryptedSecret, proof, registerParams }
}

const prepareWrap = async (
  userPrivKey: bigint,
  amount: string,
  encryptedBalance: bigint,
  encryptedSecret: bigint,
) => {
  // decrypt balance
  const secret = await decryptSelf(encryptedSecret, userPrivKey)
  const { input0: balance } = await decryptSelfPacked(encryptedBalance, secret)

  // generate new secret and encrypted balance
  const newBalance = balance + BigInt(amount)
  const newSecret = await generateSecret()
  const newEncryptedBalance = await encryptSelfPacked(newBalance, newSecret, newSecret)
  const newEncryptedSecret = await encryptSelf(newSecret, userPrivKey)

  // generate proof
  const rawInputs = {
    encryptedBalance,
    amount,
    newEncryptedBalance,
    newEncryptedSecret,
    balance,
    secret,
    newSecret,
    privateKey: userPrivKey,
  }
  const input = utils.stringifyBigInts(rawInputs)
  const proofData = await generateProof('wrapVerifier', input)
  const proof = toSolidityInputProof(proofData)

  // wrap params
  const wrapParams = {
    amount,
    newEncryptedBalance: bigintToHex(newEncryptedBalance),
    newEncryptedSecret: bigintToHex(newEncryptedSecret),
  }

  return { newSecret, newEncryptedBalance, newEncryptedSecret, proof, wrapParams }
}

const prepareSend = async (
  sender: string,
  recipient: string,
  encryptedBalance: bigint,
  encryptedSecret: bigint,
  amount: string,
  senderPrivKey: bigint,
  receiverOrAdminPubKey: PublicKey,
  useAdminFallback: boolean,
) => {
  // generate commitment
  const nullifier = await generateNullifier()
  const commitment = poseidon.hash([BigInt(sender), BigInt(recipient), BigInt(amount), nullifier])

  // decrypt balance
  const secret = await decryptSelf(encryptedSecret, senderPrivKey)
  const { input0: balance } = await decryptSelfPacked(encryptedBalance, secret)

  // encrypt data
  const encryptedAmount = await encryptSelfPacked(BigInt(amount), nullifier, nullifier)
  const encryptedNullifier = await encryptECDH(nullifier, senderPrivKey, receiverOrAdminPubKey)

  // generate new secret and encrypted balance
  const newSecret = await generateSecret()
  const newBalance = balance - BigInt(amount)
  const newEncryptedBalance = await encryptSelfPacked(newBalance, newSecret, newSecret)
  const newEncryptedSecret = await encryptSelf(newSecret, senderPrivKey)

  // generate proof
  const rawInputs = {
    sender: BigInt(sender),
    recipient: BigInt(recipient),
    commitment,
    encryptedBalance,
    newEncryptedBalance,
    newEncryptedSecret,
    receiverPublicKeyX: receiverOrAdminPubKey.x,
    receiverPublicKeyY: receiverOrAdminPubKey.y,
    encryptedAmount,
    encryptedNullifier,
    amount: BigInt(amount),
    nullifier,
    balance,
    secret,
    newSecret,
    senderPrivKey,
  }
  const input = utils.stringifyBigInts(rawInputs)
  const proofData = await generateProof('sendVerifier', input)
  const proof = toSolidityInputProof(proofData)

  // send funds
  const sendParams = {
    recipient,
    commitment: bigintToHex(commitment),
    useAdminFallback,
    encryptedAmount: bigintToHex(encryptedAmount),
    encryptedNullifier: bigintToHex(encryptedNullifier),
    newEncryptedBalance: bigintToHex(newEncryptedBalance),
    newEncryptedSecret: bigintToHex(newEncryptedSecret),
  }

  return {
    commitment,
    encryptedAmount,
    encryptedNullifier,
    newEncryptedBalance,
    newEncryptedSecret,
    proof,
    sendParams,
  }
}

const prepareAccept = async (
  sender: string,
  recipient: string,
  commitment: bigint,
  encryptedBalance: bigint,
  encryptedSecret: bigint,
  encryptedAmount: bigint,
  encryptedNullifier: bigint,
  senderPubKey: PublicKey,
  receiverPrivKey: bigint,
) => {
  // decrypt balance
  const secret = await decryptSelf(encryptedSecret, receiverPrivKey)
  const { input0: balance } = await decryptSelfPacked(encryptedBalance, secret)

  // decrypt amount and nullifier
  const nullifier = await decryptECDH(encryptedNullifier, receiverPrivKey, senderPubKey)
  const { input0: amount, input1: nullifierUnpacked } = await decryptSelfPacked(
    encryptedAmount,
    nullifier,
  )
  assert(
    nullifierUnpacked === nullifier,
    `Nullifier mismatch: ${nullifierUnpacked} !== ${nullifier}`,
  )

  // generate new secret and encrypted balance
  const newSecret = await generateSecret()
  const newBalance = balance + BigInt(amount)
  const newEncryptedBalance = await encryptSelfPacked(newBalance, newSecret, newSecret)
  const newEncryptedSecret = await encryptSelf(newSecret, receiverPrivKey)

  // generate proof
  const rawInputs = {
    sender: BigInt(sender),
    recipient: BigInt(recipient),
    commitment,
    encryptedBalance,
    newEncryptedBalance,
    newEncryptedSecret,
    amount,
    nullifier,
    balance,
    secret,
    newSecret,
    userPrivKey: receiverPrivKey,
  }
  const input = utils.stringifyBigInts(rawInputs)
  const proofData = await generateProof('acceptVerifier', input)
  const proof = toSolidityInputProof(proofData)

  // accept funds
  const acceptParams = {
    sender,
    newEncryptedBalance: bigintToHex(newEncryptedBalance),
    newEncryptedSecret: bigintToHex(newEncryptedSecret),
  }

  return {
    newEncryptedBalance,
    newEncryptedSecret,
    proof,
    acceptParams,
  }
}

const prepareCancel = async (
  sender: string,
  recipient: string,
  commitment: bigint,
  encryptedBalance: bigint,
  encryptedSecret: bigint,
  encryptedAmount: bigint,
  encryptedNullifier: bigint,
  senderPrivKey: bigint,
  receiverPubKey: PublicKey,
) => {
  // decrypt balance
  const secret = await decryptSelf(encryptedSecret, senderPrivKey)
  const { input0: balance, input1: secretUnpacked } = await decryptSelfPacked(
    encryptedBalance,
    secret,
  )
  assert(secretUnpacked === secret, `Secret mismatch: ${secretUnpacked} !== ${secret}`)

  // decrypt amount
  const nullifier = await decryptECDH(encryptedNullifier, senderPrivKey, receiverPubKey)
  const { input0: amount, input1: nullifierUnpacked } = await decryptSelfPacked(
    encryptedAmount,
    nullifier,
  )
  assert(
    nullifierUnpacked === nullifier,
    `Nullifier mismatch: ${nullifierUnpacked} !== ${nullifier}`,
  )

  // generate new secret and encrypted balance
  const newSecret = await generateSecret()
  const newBalance = balance + BigInt(amount)
  const newEncryptedBalance = await encryptSelfPacked(newBalance, newSecret, newSecret)
  const newEncryptedSecret = await encryptSelf(newSecret, senderPrivKey)

  // generate proof
  const rawInputs = {
    sender: BigInt(sender),
    recipient: BigInt(recipient),
    commitment,
    encryptedBalance,
    newEncryptedBalance,
    newEncryptedSecret,
    amount,
    nullifier,
    balance,
    secret,
    newSecret,
    userPrivKey: senderPrivKey,
  }
  const input = utils.stringifyBigInts(rawInputs)
  const proofData = await generateProof('cancelVerifier', input)
  const proof = toSolidityInputProof(proofData)

  // cancel send
  const cancelParams = {
    recipient,
    newEncryptedBalance: bigintToHex(newEncryptedBalance),
    newEncryptedSecret: bigintToHex(newEncryptedSecret),
  }

  return {
    newEncryptedBalance,
    newEncryptedSecret,
    proof,
    cancelParams,
  }
}

const prepareUnwrap = async (
  userPrivKey: bigint,
  recipient: string,
  amount: string,
  encryptedBalance: bigint,
  encryptedSecret: bigint,
) => {
  // decrypt balance
  const secret = await decryptSelf(encryptedSecret, userPrivKey)
  const { input0: balance, input1: secretUnpacked } = await decryptSelfPacked(
    encryptedBalance,
    secret,
  )
  assert(secretUnpacked === secret, `Secret mismatch: ${secretUnpacked} !== ${secret}`)

  // generate new secret and encrypted balance
  const newSecret = await generateSecret()
  const newBalance = balance - BigInt(amount)
  const newEncryptedBalance = await encryptSelfPacked(newBalance, newSecret, newSecret)
  const newEncryptedSecret = await encryptSelf(newSecret, userPrivKey)

  // generate proof
  const rawInputs = {
    encryptedBalance,
    amount,
    newEncryptedBalance,
    newEncryptedSecret,
    balance,
    secret,
    newSecret,
    privateKey: userPrivKey,
  }
  const input = utils.stringifyBigInts(rawInputs)
  const proofData = await generateProof('unwrapVerifier', input)
  const proof = toSolidityInputProof(proofData)

  const unwrapParams = {
    amount,
    recipient,
    newEncryptedBalance: bigintToHex(newEncryptedBalance),
    newEncryptedSecret: bigintToHex(newEncryptedSecret),
  }

  return {
    newEncryptedBalance,
    newEncryptedSecret,
    proof,
    unwrapParams,
  }
}

const prepareReveal = async (
  userPrivKey: bigint,
  encryptedBalance: bigint,
  encryptedSecret: bigint,
) => {
  // decrypt balance
  const secret = await decryptSelf(encryptedSecret, userPrivKey)
  const { input0: balance, input1: secretUnpacked } = await decryptSelfPacked(
    encryptedBalance,
    secret,
  )
  assert(secretUnpacked === secret, `Secret mismatch: ${secretUnpacked} !== ${secret}`)

  // generate proof
  const rawInputs = {
    encryptedBalance,
    balance,
    secret,
    privateKey: userPrivKey,
  }
  const input = utils.stringifyBigInts(rawInputs)
  const proofData = await generateProof('revealVerifier', input)
  const proof = toSolidityInputProof(proofData)

  return {
    balance,
    proof,
  }
}

const prepareRevealTo = async (
  userPrivKey: bigint,
  encryptedBalance: bigint,
  encryptedSecret: bigint,
  receiver: string,
  receiverPubKey: PublicKey,
) => {
  // decrypt balance
  const secret = await decryptSelf(encryptedSecret, userPrivKey)
  const { input0: balance, input1: secretUnpacked } = await decryptSelfPacked(
    encryptedBalance,
    secret,
  )
  assert(secretUnpacked === secret, `Secret mismatch: ${secretUnpacked} !== ${secret}`)

  // reencrypt secret
  const reencryptedSecret = await encryptECDH(secret, userPrivKey, receiverPubKey)

  // generate proof
  const rawInputs = {
    encryptedBalance,
    viewerPublicKeyX: receiverPubKey.x,
    viewerPublicKeyY: receiverPubKey.y,
    reencryptedSecret,
    balance,
    secret,
    privateKey: userPrivKey,
  }
  const input = utils.stringifyBigInts(rawInputs)
  const proofData = await generateProof('revealToVerifier', input)
  const proof = toSolidityInputProof(proofData)

  // reveal to params
  const revealToParams = {
    viewer: receiver,
    reencryptedSecret: bigintToHex(reencryptedSecret),
  }

  return {
    revealToParams,
    proof,
    reencryptedSecret,
  }
}

const mockProof = {
  pA: [bigintToHex(1n), bigintToHex(2n)],
  pB: [
    [bigintToHex(3n), bigintToHex(4n)],
    [bigintToHex(5n), bigintToHex(6n)],
  ],
  pC: [bigintToHex(7n), bigintToHex(8n)],
}
