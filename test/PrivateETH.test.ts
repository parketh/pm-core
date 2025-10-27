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
  encryptSelfPacked,
  encryptPacked,
  generateBlinding,
  generateNullifier,
  decryptSelfPacked,
  decryptPacked,
} from '../utils/ecdh.utils'
import { utils } from 'ffjavascript'
import { wrap } from 'module'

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
  let alicePrivKey: bigint
  let alicePubKey: PublicKey
  let bobPrivKey: bigint
  let bobPubKey: PublicKey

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
    ;[admin, alice, bob] = await ethers.getSigners()

    // generate user keypairs
    alicePrivKey = await generatePrivateKey('alice')
    alicePubKey = await getPublicKey(alicePrivKey)
    bobPrivKey = await generatePrivateKey('bob')
    bobPubKey = await getPublicKey(bobPrivKey)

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

  it('constructor(): should init state correctly', async () => {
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
    expect(encryptedBalanceEvt.args.newEncryptedBalance).to.equal(bigintToHex(encryptedBalance))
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
    const { encryptedBalance, proof, registerParams } = await prepareRegister(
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
    } = await prepareWrap(alicePrivKey, ethers.utils.parseEther('1').toString(), encryptedBalance)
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
    expect(encryptedBalanceEvt.args.newEncryptedBalance).to.equal(bigintToHex(newEncryptedBalance))
  })

  it('wrap(): should revert for unregistered sender', async () => {
    // register alice
    const { encryptedBalance } = await prepareRegister(alicePrivKey, alicePubKey)

    // alice wrap ETH -> pETH
    const { proof: wrapProof, wrapParams } = await prepareWrap(
      alicePrivKey,
      ethers.utils.parseEther('1').toString(),
      encryptedBalance,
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
      await prepareWrap(alicePrivKey, ethers.utils.parseEther('0').toString(), encryptedBalance)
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
      proof: wrapProofA,
      wrapParams: wrapParamsA,
    } = await prepareWrap(alicePrivKey, ethers.utils.parseEther('1').toString(), balanceAlice)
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
      proof: proofSend,
      sendParams: sendParamsSend,
    } = await prepareSend(
      alice.address,
      bob.address,
      balanceAlice2,
      ethers.utils.parseEther('1').toString(),
      alicePrivKey,
      bobPubKey,
      false,
    )
    const tx = await privateETH.connect(alice).send(sendParamsSend, proofSend.proof)
    const receipt = await tx.wait()

    // check state
    const contractBalanceAlice = await privateETH.encryptedBalances(alice.address)
    const decryptedBalance = await decryptSelfPacked(BigInt(contractBalanceAlice), alicePrivKey)
    expect(decryptedBalance.input1.toString()).to.equal(ethers.utils.parseEther('0').toString())
    const contractBalanceBob = await privateETH.encryptedBalances(bob.address)
    expect(contractBalanceBob).to.equal(contractBalanceBobBefore) // unchanged

    // check emitted events
    const sendEvt = receipt.events[0]
    expect(sendEvt.event).to.equal('Send')
    expect(sendEvt.args.sender).to.equal(alice.address)
    expect(sendEvt.args.recipient).to.equal(bob.address)

    const encryptedBalanceEvt = receipt.events[1]
    expect(encryptedBalanceEvt.event).to.equal('EncryptedBalance')
    expect(encryptedBalanceEvt.args.user).to.equal(alice.address)
    expect(encryptedBalanceEvt.args.newEncryptedBalance).to.equal(bigintToHex(balanceAlice3))

    const encryptedDataSenderEvt = receipt.events[2]
    expect(encryptedDataSenderEvt.event).to.equal('ShareData')
    expect(encryptedDataSenderEvt.args.sender).to.equal(alice.address)
    expect(encryptedDataSenderEvt.args.recipient).to.equal(bob.address)
    expect(encryptedDataSenderEvt.args.useAdminFallback).to.equal(false)
    expect(encryptedDataSenderEvt.args.encryptedDataSender).to.equal(
      sendParamsSend.encryptedDataSender,
    )
    expect(encryptedDataSenderEvt.args.encryptedDataRecipient).to.equal(
      sendParamsSend.encryptedDataRecipient,
    )
  })

  it('send(): should revert for unregistered sender', async () => {
    // send funds from alice to bob
    const { proof, sendParams } = await prepareSend(
      alice.address,
      bob.address,
      0n,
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
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // send funds from alice to bob
    const { proof, sendParams } = await prepareSend(
      alice.address,
      bob.address,
      0n,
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
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(alicePrivKey, ethers.utils.parseEther('1').toString(), encryptedBalance)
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
      proof: sendProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, sendProofA.proof)).to.not.be
      .reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(alicePrivKey, ethers.utils.parseEther('1').toString(), encryptedBalance)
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
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(alicePrivKey, ethers.utils.parseEther('2').toString(), encryptedBalance)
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
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(alicePrivKey, ethers.utils.parseEther('1').toString(), encryptedBalance)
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

    // send with incorrect encrypted data sender
    await expect(
      privateETH
        .connect(alice)
        .send({ ...sendParams, encryptedDataSender: bigintToHex(1n) }, sendProof.proof),
    ).to.be.revertedWith('InvalidProof')

    // send with incorrect encrypted data recipient
    await expect(
      privateETH
        .connect(alice)
        .send({ ...sendParams, encryptedDataRecipient: bigintToHex(1n) }, sendProof.proof),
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
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // register bob
    const {
      encryptedBalance: encryptedBalanceB,
      proof: registerProofB,
      registerParams: registerParamsB,
    } = await prepareRegister(bobPrivKey, bobPubKey)
    await expect(privateETH.connect(bob).register(registerParamsB, registerProofB.proof)).to.not.be
      .reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(alicePrivKey, ethers.utils.parseEther('1').toString(), encryptedBalanceA)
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
    } = await prepareAccept(
      alice.address,
      bob.address,
      commitment,
      encryptedBalanceB,
      sendParams.encryptedDataRecipient,
      alicePubKey,
      bobPrivKey,
    )
    const tx = await privateETH.connect(bob).accept(acceptParams, acceptProof.proof)
    const receipt = await tx.wait()

    // check state
    const contractEncryptedBalance = await privateETH.encryptedBalances(bob.address)
    const decryptedBalance = await decryptSelfPacked(BigInt(contractEncryptedBalance), bobPrivKey)
    expect(decryptedBalance.input1.toString()).to.equal(ethers.utils.parseEther('1').toString())
    const contractPendingCommitments = await privateETH.pendingCommitments(
      alice.address,
      bob.address,
    )
    expect(contractPendingCommitments).to.equal(bigintToHex(0n))
    const contractNullifierHashes = await privateETH.nullifierHashes(acceptParams.nullifierHash)
    expect(contractNullifierHashes).to.equal(true)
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
    expect(encryptedBalanceEvt.args.newEncryptedBalance).to.equal(bigintToHex(encryptedBalanceB2))
  })

  it('accept(): should be able to accept even if registered after send request', async () => {
    // register alice
    const {
      encryptedBalance: encryptedBalanceA,
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(alicePrivKey, ethers.utils.parseEther('1').toString(), encryptedBalanceA)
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
      ethers.utils.parseEther('1').toString(),
      alicePrivKey,
      adminPubKey, // use admin pubkey as fallback
      true,
    )
    const sendTx = await privateETH.connect(alice).send(sendParams, sendProof.proof)
    const sendReceipt = await sendTx.wait()

    // admin decrypts data and re-encrypts it for bob
    const decryptedData = await decryptPacked(
      BigInt(sendReceipt.events[2].args.encryptedDataRecipient),
      adminPrivKey,
      alicePubKey,
      0n,
    )
    const encryptedData = await encryptPacked(
      decryptedData.input0,
      decryptedData.input1,
      adminPrivKey,
      bobPubKey,
      0n,
    )

    // register bob
    const {
      encryptedBalance: encryptedBalanceB,
      proof: registerProofB,
      registerParams: registerParamsB,
    } = await prepareRegister(bobPrivKey, bobPubKey)
    await expect(privateETH.connect(bob).register(registerParamsB, registerProofB.proof)).to.not.be
      .reverted

    // accept send request
    const {
      proof: acceptProof,
      acceptParams,
      newEncryptedBalance: encryptedBalanceB2,
    } = await prepareAccept(
      alice.address,
      bob.address,
      commitment,
      encryptedBalanceB,
      bigintToHex(encryptedData),
      adminPubKey, // pass admin pubkey to decrypt
      bobPrivKey,
    )
    await expect(privateETH.connect(bob).accept(acceptParams, acceptProof.proof)).to.not.be.reverted
  })

  it('accept(): should revert for non-existent commitment', async () => {
    // register bob
    const {
      encryptedBalance: encryptedBalanceB,
      proof: registerProofB,
      registerParams: registerParamsB,
    } = await prepareRegister(bobPrivKey, bobPubKey)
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
    const encryptedData = await encryptPacked(nullifier, amount, bobPrivKey, alicePubKey, 0n)

    // new blinding and encrypted balance
    const newBlinding = await generateBlinding()
    const newEncryptedBalance = await encryptSelfPacked(newBlinding, amount, bobPrivKey)

    // try accept send request
    const { proof: acceptProof, acceptParams } = await prepareAccept(
      alice.address,
      bob.address,
      commitment,
      newEncryptedBalance,
      bigintToHex(encryptedData),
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
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // register bob
    const {
      encryptedBalance: encryptedBalanceB,
      proof: registerProofB,
      registerParams: registerParamsB,
    } = await prepareRegister(bobPrivKey, bobPubKey)
    await expect(privateETH.connect(bob).register(registerParamsB, registerProofB.proof)).to.not.be
      .reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(alicePrivKey, ethers.utils.parseEther('1').toString(), encryptedBalanceA)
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
      sendParams.encryptedDataRecipient,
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
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // register bob
    const {
      encryptedBalance: encryptedBalanceB,
      proof: registerProofB,
      registerParams: registerParamsB,
    } = await prepareRegister(bobPrivKey, bobPubKey)
    await expect(privateETH.connect(bob).register(registerParamsB, registerProofB.proof)).to.not.be
      .reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(alicePrivKey, ethers.utils.parseEther('1').toString(), encryptedBalanceA)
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
      sendParams.encryptedDataRecipient,
      alicePubKey,
      bobPrivKey,
    )

    // accept with wrong nullifier hash
    await expect(
      privateETH
        .connect(bob)
        .accept({ ...acceptParams, nullifierHash: bigintToHex(1n) }, acceptProof.proof),
    ).to.be.revertedWith('InvalidProof')

    // accept with wrong encrypted balance
    await expect(
      privateETH
        .connect(bob)
        .accept({ ...acceptParams, newEncryptedBalance: bigintToHex(1n) }, acceptProof.proof),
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
      proof: registerProofA,
      registerParams: registerParamsA,
    } = await prepareRegister(alicePrivKey, alicePubKey)
    await expect(privateETH.connect(alice).register(registerParamsA, registerProofA.proof)).to.not
      .be.reverted

    // wrap ETH -> pETH
    const {
      newEncryptedBalance: encryptedBalanceA2,
      proof: wrapProof,
      wrapParams,
    } = await prepareWrap(alicePrivKey, ethers.utils.parseEther('1').toString(), encryptedBalanceA)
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
    } = await prepareSend(
      alice.address,
      bob.address,
      encryptedBalanceA2,
      ethers.utils.parseEther('1').toString(),
      alicePrivKey,
      adminPubKey,
      true,
    )
    await expect(privateETH.connect(alice).send(sendParams, sendProof.proof)).to.not.be.reverted

    // cancel send request
    const {
      proof: cancelProof,
      cancelParams,
      newEncryptedBalance: encryptedBalanceA4,
    } = await prepareCancel(
      alice.address,
      bob.address,
      commitment,
      encryptedBalanceA3,
      sendParams.encryptedDataSender,
      alicePrivKey,
    )
    const tx = await privateETH.connect(alice).cancel(cancelParams, cancelProof.proof)
    const receipt = await tx.wait()

    console.log({
      encryptedBalanceA: bigintToHex(encryptedBalanceA),
      encryptedBalanceA2: bigintToHex(encryptedBalanceA2),
      encryptedBalanceA3: bigintToHex(encryptedBalanceA3),
      encryptedBalanceA4: bigintToHex(encryptedBalanceA4),
    })

    // TODO: check state

    // check events
    const cancelEvt = receipt.events[0]
    expect(cancelEvt.event).to.equal('Cancel')
    expect(cancelEvt.args.sender).to.equal(alice.address)
    expect(cancelEvt.args.recipient).to.equal(bob.address)
    expect(cancelEvt.args.commitment).to.equal(bigintToHex(commitment))

    const encryptedBalanceEvt = receipt.events[1]
    expect(encryptedBalanceEvt.event).to.equal('EncryptedBalance')
    expect(encryptedBalanceEvt.args.user).to.equal(alice.address)
    expect(encryptedBalanceEvt.args.newEncryptedBalance).to.equal(bigintToHex(encryptedBalanceA4))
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
  // generate blinding and encrypted balance
  const blinding = await generateBlinding()
  const encryptedBalance = await encryptSelfPacked(blinding, startingBalance, userPrivKey)

  // generate proof
  const rawInputs = {
    encryptedBalance,
    publicKeyX: userPubKey.x,
    publicKeyY: userPubKey.y,
    blinding,
    privateKey: userPrivKey,
  }
  const input = utils.stringifyBigInts(rawInputs)
  const proofData = await generateProof('registerVerifier', input)
  const proof = toSolidityInputProof(proofData)

  // register user
  const registerParams = {
    publicKey: toSolidityInputKeypair(userPubKey),
    encryptedBalance: bigintToHex(encryptedBalance),
  }

  return { blinding, encryptedBalance, proof, registerParams }
}

const prepareWrap = async (userPrivKey: bigint, amount: string, encryptedBalance: bigint) => {
  // decrypt balance
  const { input0: blinding, input1: balance } = await decryptSelfPacked(
    encryptedBalance,
    userPrivKey,
  )

  // generate new blinding and encrypted balance
  const newBalance = balance + BigInt(amount)
  const newBlinding = await generateBlinding()
  const newEncryptedBalance = await encryptSelfPacked(newBlinding, newBalance, userPrivKey)

  // generate proof
  const rawInputs = {
    encryptedBalance,
    amount,
    newEncryptedBalance,
    balance,
    blinding,
    newBlinding,
    privateKey: userPrivKey,
  }
  const input = utils.stringifyBigInts(rawInputs)
  const proofData = await generateProof('wrapVerifier', input)
  const proof = toSolidityInputProof(proofData)

  // wrap params
  const wrapParams = {
    amount,
    newEncryptedBalance: bigintToHex(newEncryptedBalance),
  }

  return { newBlinding, newEncryptedBalance, proof, wrapParams }
}

const prepareSend = async (
  sender: string,
  recipient: string,
  encryptedBalance: bigint,
  amount: string,
  senderPrivKey: bigint,
  receiverOrAdminPubKey: PublicKey,
  useAdminFallback: boolean,
) => {
  // generate commitment
  const nullifier = await generateNullifier()
  const commitment = poseidon.hash([BigInt(sender), BigInt(recipient), BigInt(amount), nullifier])

  // decrypt balance
  const { input0: blinding, input1: balance } = await decryptSelfPacked(
    encryptedBalance,
    senderPrivKey,
  )

  // encrypt data
  const encryptedDataSender = await encryptSelfPacked(
    BigInt(nullifier),
    BigInt(amount),
    senderPrivKey,
  )
  const encryptedDataRecipient = await encryptPacked(
    BigInt(nullifier),
    BigInt(amount),
    senderPrivKey,
    receiverOrAdminPubKey,
    0n,
  )

  // generate new blinding and encrypted balance
  const newBlinding = await generateBlinding()
  const newBalance = balance - BigInt(amount)
  const newEncryptedBalance = await encryptSelfPacked(newBlinding, newBalance, senderPrivKey)

  // generate proof
  const rawInputs = {
    sender: BigInt(sender),
    recipient: BigInt(recipient),
    commitment,
    encryptedBalance,
    newEncryptedBalance,
    receiverPublicKeyX: receiverOrAdminPubKey.x,
    receiverPublicKeyY: receiverOrAdminPubKey.y,
    ciphertextRecipient: encryptedDataRecipient,
    ciphertextSender: encryptedDataSender,
    amount: BigInt(amount),
    nullifier,
    balance: BigInt(balance),
    blinding,
    newBlinding,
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
    encryptedDataSender: bigintToHex(encryptedDataSender),
    encryptedDataRecipient: bigintToHex(encryptedDataRecipient),
    newEncryptedBalance: bigintToHex(newEncryptedBalance),
  }

  return {
    commitment,
    encryptedDataSender,
    encryptedDataRecipient,
    newEncryptedBalance,
    proof,
    sendParams,
  }
}

const prepareAccept = async (
  sender: string,
  recipient: string,
  commitment: bigint,
  encryptedBalance: bigint,
  encryptedDataRecipient: string,
  senderPubKey: PublicKey,
  receiverPrivKey: bigint,
) => {
  // decrypt balance
  const { input0: blinding, input1: balance } = await decryptSelfPacked(
    encryptedBalance,
    receiverPrivKey,
  )

  // decrypt amount and nullifier
  const { input0: nullifier, input1: amount } = await decryptPacked(
    BigInt(encryptedDataRecipient),
    receiverPrivKey,
    senderPubKey,
    0n,
  )
  const nullifierHash = poseidon.hash([nullifier])

  // generate new blinding and encrypted balance
  const newBlinding = await generateBlinding()
  const newBalance = balance + BigInt(amount)
  const newEncryptedBalance = await encryptSelfPacked(newBlinding, newBalance, receiverPrivKey)

  // generate proof
  const rawInputs = {
    sender: BigInt(sender),
    recipient: BigInt(recipient),
    commitment,
    nullifierHash,
    encryptedBalance,
    newEncryptedBalance: BigInt(newEncryptedBalance),
    amount,
    nullifier,
    balance,
    blinding,
    newBlinding,
    userPrivKey: receiverPrivKey,
  }
  const input = utils.stringifyBigInts(rawInputs)
  const proofData = await generateProof('acceptVerifier', input)
  const proof = toSolidityInputProof(proofData)

  // accept funds
  const acceptParams = {
    sender,
    nullifierHash: bigintToHex(nullifierHash),
    newEncryptedBalance: bigintToHex(newEncryptedBalance),
  }

  return {
    newEncryptedBalance,
    proof,
    acceptParams,
    nullifierHash,
  }
}

const prepareCancel = async (
  sender: string,
  recipient: string,
  commitment: bigint,
  encryptedBalance: bigint,
  encryptedDataSender: string,
  senderPrivKey: bigint,
) => {
  // decrypt balance
  const { input0: blinding, input1: balance } = await decryptSelfPacked(
    encryptedBalance,
    senderPrivKey,
  )

  // decrypt amount
  const { input0: nullifier, input1: amount } = await decryptSelfPacked(
    BigInt(encryptedDataSender),
    senderPrivKey,
  )

  // generate new blinding and encrypted balance
  const newBlinding = await generateBlinding()
  const newBalance = balance + BigInt(amount)
  const newEncryptedBalance = await encryptSelfPacked(newBlinding, newBalance, senderPrivKey)

  // generate proof
  const rawInputs = {
    sender: BigInt(sender),
    recipient: BigInt(recipient),
    commitment,
    encryptedBalance,
    newEncryptedBalance: BigInt(newEncryptedBalance),
    amount,
    nullifier,
    balance,
    blinding,
    newBlinding,
    userPrivKey: senderPrivKey,
  }
  const input = utils.stringifyBigInts(rawInputs)
  const proofData = await generateProof('cancelVerifier', input)
  const proof = toSolidityInputProof(proofData)

  // cancel send
  const cancelParams = {
    recipient,
    newEncryptedBalance: bigintToHex(newEncryptedBalance),
  }

  return {
    newEncryptedBalance,
    proof,
    cancelParams,
  }
}
