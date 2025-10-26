import { Contract } from 'ethers'
import { ethers } from 'hardhat'
import { SignerWithAddress } from '@nomiclabs/hardhat-ethers/signers'
import { expect } from './shared/expect'
import { bigintToHex, padHex } from '../utils/types.utils'
import {
  generateBlinding,
  generatePrivateKey,
  getPublicKey,
  PublicKey,
  toSolidityInput as toSolidityInputKeypair,
} from '../utils/keypair.utils'
import { generateProof, toSolidityInput as toSolidityInputProof } from '../utils/proof.utils'
import { poseidon } from '@iden3/js-crypto'
import { encrypt, encryptSelf } from '../utils/ecdh.utils'
import { utils } from 'ffjavascript'

describe('PrivateETH', function () {
  const WITHDRAW_FEE_BPS = 30 // 0.3%

  let privateETH: Contract
  let registerVerifier: Contract
  let sendVerifier: Contract
  let acceptVerifier: Contract
  let cancelVerifier: Contract
  let mintVerifier: Contract
  let burnVerifier: Contract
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
      'MintVerifier',
      'BurnVerifier',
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
    mintVerifier = verifiers['MintVerifier']
    burnVerifier = verifiers['BurnVerifier']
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
      mintVerifier.address,
      burnVerifier.address,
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

    const contractMintVerifier = await privateETH.MINT_VERIFIER()
    expect(contractMintVerifier).to.equal(mintVerifier.address)

    const contractBurnVerifier = await privateETH.BURN_VERIFIER()
    expect(contractBurnVerifier).to.equal(burnVerifier.address)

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
        mintVerifier.address,
        burnVerifier.address,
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
        mintVerifier.address,
        burnVerifier.address,
        revealVerifier.address,
        revealToVerifier.address,
        WITHDRAW_FEE_BPS,
      ),
    ).to.be.revertedWith('MissingPublicKey')
  })

  it('register(): should register a user correctly', async () => {
    // generate blinding and encrypted balance
    const blinding = await generateBlinding()
    const encryptedBalance = poseidon.hash([0n, blinding])
    const encryptedBlinding = await encryptSelf(blinding, alicePrivKey)

    // generate proof
    const rawInputs = {
      encryptedBalance,
      encryptedBlinding,
      publicKeyX: bigintToHex(alicePubKey.x),
      publicKeyY: bigintToHex(alicePubKey.y),
      blinding,
      privateKey: bigintToHex(alicePrivKey),
    }
    const input = utils.stringifyBigInts(rawInputs)
    const proofData = await generateProof('registerVerifier', input)
    const proof = toSolidityInputProof(proofData)

    // register user
    const registerParams = {
      publicKey: toSolidityInputKeypair(alicePubKey),
      encryptedBalance: bigintToHex(encryptedBalance),
      encryptedBlinding: bigintToHex(encryptedBlinding),
    }
    const tx = await privateETH.connect(alice).register(registerParams, proof.proof)
    const receipt = await tx.wait()

    // check state
    const contractPublicKey = await privateETH.publicKeys(alice.address)
    expect(contractPublicKey.x).to.equal(bigintToHex(alicePubKey.x))
    expect(contractPublicKey.y).to.equal(bigintToHex(alicePubKey.y))
    const contractEncryptedBalance = await privateETH.encryptedBalances(alice.address)
    expect(contractEncryptedBalance).to.equal(bigintToHex(encryptedBalance))

    // check event
    const registerEvt = receipt.events[0]
    expect(registerEvt.event).to.equal('Register')
    expect(registerEvt.args.user).to.equal(alice.address)
    expect(registerEvt.args.publicKey.x).to.equal(bigintToHex(alicePubKey.x))
    expect(registerEvt.args.publicKey.y).to.equal(bigintToHex(alicePubKey.y))
  })

  it('register(): should revert if public key is empty', async () => {
    // generate blinding and encrypted balance
    const blinding = await generateBlinding()
    const encryptedBalance = poseidon.hash([0n, blinding])
    const encryptedBlinding = await encryptSelf(blinding, alicePrivKey)

    // generate proof
    const rawInputs = {
      encryptedBalance,
      encryptedBlinding,
      publicKeyX: bigintToHex(alicePubKey.x),
      publicKeyY: bigintToHex(alicePubKey.y),
      blinding,
      privateKey: bigintToHex(alicePrivKey),
    }
    const input = utils.stringifyBigInts(rawInputs)
    const proofData = await generateProof('registerVerifier', input)
    const proof = toSolidityInputProof(proofData)

    // register user
    const registerParams = {
      publicKey: toSolidityInputKeypair({ x: BigInt(0), y: BigInt(0) }),
      encryptedBalance: bigintToHex(encryptedBalance),
      encryptedBlinding: bigintToHex(encryptedBlinding),
    }
    await expect(
      privateETH.connect(alice).register(registerParams, proof.proof),
    ).to.be.revertedWith('MissingPublicKey')
  })

  it('register(): should revert if user already registered', async () => {
    // generate blinding and encrypted balance
    const blinding = await generateBlinding()
    const encryptedBalance = poseidon.hash([0n, blinding])
    const encryptedBlinding = await encryptSelf(blinding, alicePrivKey)

    // generate proof
    const rawInputs = {
      encryptedBalance,
      encryptedBlinding,
      publicKeyX: bigintToHex(alicePubKey.x),
      publicKeyY: bigintToHex(alicePubKey.y),
      blinding,
      privateKey: bigintToHex(alicePrivKey),
    }
    const input = utils.stringifyBigInts(rawInputs)
    const proofData = await generateProof('registerVerifier', input)
    const proof = toSolidityInputProof(proofData)

    // register user
    const registerParams = {
      publicKey: toSolidityInputKeypair(alicePubKey),
      encryptedBalance: bigintToHex(encryptedBalance),
      encryptedBlinding: bigintToHex(encryptedBlinding),
    }
    await expect(privateETH.connect(alice).register(registerParams, proof.proof)).to.not.be.reverted

    // register user again
    await expect(
      privateETH.connect(alice).register(registerParams, proof.proof),
    ).to.be.revertedWith('AlreadyRegistered')
  })

  it('register(): should reject for invalid proof', async () => {
    // generate blinding and encrypted balance
    const blinding = await generateBlinding()
    const encryptedBalance = poseidon.hash([0n, blinding])
    const encryptedBlinding = await encryptSelf(blinding, alicePrivKey)

    // generate proof
    const rawInputs = {
      encryptedBalance,
      encryptedBlinding,
      publicKeyX: bigintToHex(alicePubKey.x),
      publicKeyY: bigintToHex(alicePubKey.y),
      blinding,
      privateKey: bigintToHex(alicePrivKey),
    }
    const input = utils.stringifyBigInts(rawInputs)
    const proofData = await generateProof('registerVerifier', input)
    const proof = toSolidityInputProof(proofData)

    // register user
    const registerParams = {
      publicKey: toSolidityInputKeypair(alicePubKey),
      encryptedBalance: bigintToHex(encryptedBalance),
      encryptedBlinding: bigintToHex(encryptedBlinding),
    }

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

    // register with incorrect encrypted blinding
    await expect(
      privateETH
        .connect(alice)
        .register({ ...registerParams, encryptedBlinding: bigintToHex(1n) }, proof.proof),
    ).to.be.revertedWith('InvalidProof')

    // register with tampered proof
    await expect(
      privateETH
        .connect(alice)
        .register(registerParams, { ...proof.proof, pA: [bigintToHex(1n), bigintToHex(2n)] }),
    ).to.be.revertedWith('InvalidProof')
  })
})
