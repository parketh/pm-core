import { Contract } from 'ethers'
import { ethers } from 'hardhat'
import { SignerWithAddress } from '@nomiclabs/hardhat-ethers/signers'
import { expect } from './shared/expect'
import { bigintToHex } from '../utils/types.utils'
import { generatePrivateKey, getPublicKey, PublicKey } from '../utils/keypair.utils'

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
})
