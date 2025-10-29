import 'dotenv/config'
import { ethers } from 'ethers'
import { getPublicKey } from '../utils/keypair.utils'
import {
  prepareAccept,
  prepareCancel,
  prepareRegister,
  prepareReveal,
  prepareRevealTo,
  prepareSend,
  prepareUnwrap,
  prepareWrap,
} from '../utils/PrivateETH.utils'
import { env } from './env'

const genCalldata = async () => {
  // setup provider
  const provider = new ethers.providers.JsonRpcProvider('https://sepolia.base.org')

  // import wallets
  const alice = new ethers.Wallet(env.ALICE_PRIVATE_KEY, provider)
  const bob = new ethers.Wallet(env.BOB_PRIVATE_KEY, provider)

  // import PM keys
  const alicePrivKey = BigInt(env.ALICE_PM_PRIVKEY)
  const alicePubKey = await getPublicKey(alicePrivKey)
  const bobPrivKey = BigInt(env.BOB_PM_PRIVKEY)
  const bobPubKey = await getPublicKey(bobPrivKey)

  // generate register proof for alice
  const {
    encryptedBalance: encryptedBalanceAlice,
    encryptedSecret: encryptedSecretAlice,
    registerParams: rParamsA,
    proofData: rProofA,
  } = await prepareRegister(alicePrivKey, alicePubKey)
  console.log({
    proof: 'register alice',
    cmd: `cast send 0x8C0d2E3075cBf66b36e0D98511Ac2Be9A3CF094D "register(((bytes32,bytes32),bytes32,bytes32), (uint256[2],uint256[2][2],uint256[2]))" "((${rParamsA.publicKey.x},${rParamsA.publicKey.y}),${rParamsA.encryptedBalance},${rParamsA.encryptedSecret})" "([${rProofA.proof.pi_a[0]},${rProofA.proof.pi_a[1]}],[[${rProofA.proof.pi_b[0][1]},${rProofA.proof.pi_b[0][0]}],[${rProofA.proof.pi_b[1][1]},${rProofA.proof.pi_b[1][0]}]],[${rProofA.proof.pi_c[0]},${rProofA.proof.pi_c[1]}])" --rpc-url https://sepolia.base.org --account pm-alice-base-sepolia-dev`,
  })

  // generate register proof for bob
  const {
    encryptedBalance: encryptedBalanceBob,
    encryptedSecret: encryptedSecretBob,
    registerParams: rParamsB,
    proofData: rProofB,
  } = await prepareRegister(bobPrivKey, bobPubKey)
  console.log({
    proof: 'register bob',
    cmd: `cast send 0x8C0d2E3075cBf66b36e0D98511Ac2Be9A3CF094D "register(((bytes32,bytes32),bytes32,bytes32), (uint256[2],uint256[2][2],uint256[2]))" "((${rParamsB.publicKey.x},${rParamsB.publicKey.y}),${rParamsB.encryptedBalance},${rParamsB.encryptedSecret})" "([${rProofB.proof.pi_a[0]},${rProofB.proof.pi_a[1]}],[[${rProofB.proof.pi_b[0][1]},${rProofB.proof.pi_b[0][0]}],[${rProofB.proof.pi_b[1][1]},${rProofB.proof.pi_b[1][0]}]],[${rProofB.proof.pi_c[0]},${rProofB.proof.pi_c[1]}])" --rpc-url https://sepolia.base.org --account pm-bob-base-sepolia-dev`,
  })

  // generate wrap proof
  const wrapAmount = ethers.utils.parseEther('0.01')
  const {
    wrapParams: wParamsA,
    proofData: wProofA,
    newEncryptedBalance: encryptedBalanceAlice2,
    newEncryptedSecret: encryptedSecretAlice2,
  } = await prepareWrap(
    alicePrivKey,
    wrapAmount.toString(),
    encryptedBalanceAlice,
    encryptedSecretAlice,
  )
  console.log({
    proof: 'wrap',
    cmd: `cast send 0x8C0d2E3075cBf66b36e0D98511Ac2Be9A3CF094D "wrap((uint256,bytes32,bytes32), (uint256[2],uint256[2][2],uint256[2]))" "(${wParamsA.amount},${wParamsA.newEncryptedBalance},${wParamsA.newEncryptedSecret})" "([${wProofA.proof.pi_a[0]},${wProofA.proof.pi_a[1]}],[[${wProofA.proof.pi_b[0][1]},${wProofA.proof.pi_b[0][0]}],[${wProofA.proof.pi_b[1][1]},${wProofA.proof.pi_b[1][0]}]],[${wProofA.proof.pi_c[0]},${wProofA.proof.pi_c[1]}])" --value 0.01ether --rpc-url https://sepolia.base.org --account pm-alice-base-sepolia-dev`,
  })

  // generate send proof
  const sendAmount = ethers.utils.parseEther('0.006')
  const {
    sendParams: sParamsA,
    proofData: sProofA,
    newEncryptedBalance: encryptedBalanceAlice3,
    newEncryptedSecret: encryptedSecretAlice3,
    commitment,
    encryptedAmount,
    encryptedNullifier,
  } = await prepareSend(
    alice.address,
    bob.address,
    encryptedBalanceAlice2,
    encryptedSecretAlice2,
    sendAmount.toString(),
    alicePrivKey,
    bobPubKey,
    false,
  )
  console.log({
    proof: 'send',
    cmd: `cast send 0x8C0d2E3075cBf66b36e0D98511Ac2Be9A3CF094D "send((address,bytes32,bool,bytes32,bytes32,bytes32,bytes32), (uint256[2],uint256[2][2],uint256[2]))" "(${sParamsA.recipient},${sParamsA.commitment},${sParamsA.useAdminFallback},${sParamsA.encryptedAmount},${sParamsA.encryptedNullifier},${sParamsA.newEncryptedBalance},${sParamsA.newEncryptedSecret})" "([${sProofA.proof.pi_a[0]},${sProofA.proof.pi_a[1]}],[[${sProofA.proof.pi_b[0][1]},${sProofA.proof.pi_b[0][0]}],[${sProofA.proof.pi_b[1][1]},${sProofA.proof.pi_b[1][0]}]],[${sProofA.proof.pi_c[0]},${sProofA.proof.pi_c[1]}])" --rpc-url https://sepolia.base.org --account pm-alice-base-sepolia-dev`,
  })

  // generate accept proof
  const {
    proofData: aProofB,
    acceptParams: aParamsB,
    newEncryptedBalance: encryptedBalanceBob2,
    newEncryptedSecret: encryptedSecretBob2,
  } = await prepareAccept(
    alice.address,
    bob.address,
    commitment,
    encryptedBalanceBob,
    encryptedSecretBob,
    encryptedAmount,
    encryptedNullifier,
    alicePubKey,
    bobPrivKey,
  )
  console.log({
    proof: 'accept',
    cmd: `cast send 0x8C0d2E3075cBf66b36e0D98511Ac2Be9A3CF094D "accept((address,bytes32,bytes32), (uint256[2],uint256[2][2],uint256[2]))" "(${aParamsB.sender},${aParamsB.newEncryptedBalance},${aParamsB.newEncryptedSecret})" "([${aProofB.proof.pi_a[0]},${aProofB.proof.pi_a[1]}],[[${aProofB.proof.pi_b[0][1]},${aProofB.proof.pi_b[0][0]}],[${aProofB.proof.pi_b[1][1]},${aProofB.proof.pi_b[1][0]}]],[${aProofB.proof.pi_c[0]},${aProofB.proof.pi_c[1]}])" --rpc-url https://sepolia.base.org --account pm-bob-base-sepolia-dev`,
  })

  // generate reveal proof
  const { proofData: rvProofA, balance: rvBalanceA } = await prepareReveal(
    alicePrivKey,
    encryptedBalanceAlice3,
    encryptedSecretAlice3,
  )
  console.log({
    proof: 'reveal',
    cmd: `cast send 0x8C0d2E3075cBf66b36e0D98511Ac2Be9A3CF094D "reveal(uint256, (uint256[2],uint256[2][2],uint256[2]))" "${rvBalanceA}" "([${rvProofA.proof.pi_a[0]},${rvProofA.proof.pi_a[1]}],[[${rvProofA.proof.pi_b[0][1]},${rvProofA.proof.pi_b[0][0]}],[${rvProofA.proof.pi_b[1][1]},${rvProofA.proof.pi_b[1][0]}]],[${rvProofA.proof.pi_c[0]},${rvProofA.proof.pi_c[1]}])" --rpc-url https://sepolia.base.org --account pm-alice-base-sepolia-dev`,
  })

  // generate reveal to proof
  const { proofData: rtProofB, revealToParams: rtParamsB } = await prepareRevealTo(
    bobPrivKey,
    encryptedBalanceBob2,
    encryptedSecretBob2,
    alice.address,
    alicePubKey,
  )
  console.log({
    proof: 'reveal to',
    cmd: `cast send 0x8C0d2E3075cBf66b36e0D98511Ac2Be9A3CF094D "revealTo((address,bytes32), (uint256[2],uint256[2][2],uint256[2]))" "(${rtParamsB.viewer},${rtParamsB.reencryptedSecret})" "([${rtProofB.proof.pi_a[0]},${rtProofB.proof.pi_a[1]}],[[${rtProofB.proof.pi_b[0][1]},${rtProofB.proof.pi_b[0][0]}],[${rtProofB.proof.pi_b[1][1]},${rtProofB.proof.pi_b[1][0]}]],[${rtProofB.proof.pi_c[0]},${rtProofB.proof.pi_c[1]}])" --rpc-url https://sepolia.base.org --account pm-bob-base-sepolia-dev`,
  })

  // generate unwrap proof
  const unwrapAmount = ethers.utils.parseEther('0.006')
  const { proofData: uProofB, unwrapParams: uParamsB } = await prepareUnwrap(
    bobPrivKey,
    bob.address,
    unwrapAmount.toString(),
    encryptedBalanceBob2,
    encryptedSecretBob2,
  )
  console.log({
    proof: 'unwrap',
    cmd: `cast send 0x8C0d2E3075cBf66b36e0D98511Ac2Be9A3CF094D "unwrap((uint256,address,bytes32,bytes32), (uint256[2],uint256[2][2],uint256[2]))" "(${uParamsB.amount},${uParamsB.recipient},${uParamsB.newEncryptedBalance},${uParamsB.newEncryptedSecret})" "([${uProofB.proof.pi_a[0]},${uProofB.proof.pi_a[1]}],[[${uProofB.proof.pi_b[0][1]},${uProofB.proof.pi_b[0][0]}],[${uProofB.proof.pi_b[1][1]},${uProofB.proof.pi_b[1][0]}]],[${uProofB.proof.pi_c[0]},${uProofB.proof.pi_c[1]}])" --rpc-url https://sepolia.base.org --account pm-bob-base-sepolia-dev`,
  })

  // generate 2nd send proof
  const sendAmount2 = ethers.utils.parseEther('0.004')
  const {
    sendParams: s2ParamsA,
    proofData: s2ProofA,
    newEncryptedBalance: encryptedBalanceAlice4,
    newEncryptedSecret: encryptedSecretAlice4,
    commitment: commitment2,
    encryptedAmount: encryptedAmount2,
    encryptedNullifier: encryptedNullifier2,
  } = await prepareSend(
    alice.address,
    bob.address,
    encryptedBalanceAlice3,
    encryptedSecretAlice3,
    sendAmount2.toString(),
    alicePrivKey,
    bobPubKey,
    false,
  )
  console.log({
    proof: 'send 2',
    cmd: `cast send 0x8C0d2E3075cBf66b36e0D98511Ac2Be9A3CF094D "send((address,bytes32,bool,bytes32,bytes32,bytes32,bytes32), (uint256[2],uint256[2][2],uint256[2]))" "(${s2ParamsA.recipient},${s2ParamsA.commitment},${s2ParamsA.useAdminFallback},${s2ParamsA.encryptedAmount},${s2ParamsA.encryptedNullifier},${s2ParamsA.newEncryptedBalance},${s2ParamsA.newEncryptedSecret})" "([${s2ProofA.proof.pi_a[0]},${s2ProofA.proof.pi_a[1]}],[[${s2ProofA.proof.pi_b[0][1]},${s2ProofA.proof.pi_b[0][0]}],[${s2ProofA.proof.pi_b[1][1]},${s2ProofA.proof.pi_b[1][0]}]],[${s2ProofA.proof.pi_c[0]},${s2ProofA.proof.pi_c[1]}])" --rpc-url https://sepolia.base.org --account pm-alice-base-sepolia-dev`,
  })

  // cancel send proof
  const { cancelParams: cParamsA, proofData: cProofA } = await prepareCancel(
    alice.address,
    bob.address,
    commitment2,
    encryptedBalanceAlice4,
    encryptedSecretAlice4,
    encryptedAmount2,
    encryptedNullifier2,
    alicePrivKey,
    bobPubKey,
  )
  console.log({
    proof: 'cancel',
    cmd: `cast send 0x8C0d2E3075cBf66b36e0D98511Ac2Be9A3CF094D "cancel((address,bytes32,bytes32), (uint256[2],uint256[2][2],uint256[2]))" "(${cParamsA.recipient},${cParamsA.newEncryptedBalance},${cParamsA.newEncryptedSecret})" "([${cProofA.proof.pi_a[0]},${cProofA.proof.pi_a[1]}],[[${cProofA.proof.pi_b[0][1]},${cProofA.proof.pi_b[0][0]}],[${cProofA.proof.pi_b[1][1]},${cProofA.proof.pi_b[1][0]}]],[${cProofA.proof.pi_c[0]},${cProofA.proof.pi_c[1]}])" --rpc-url https://sepolia.base.org --account pm-alice-base-sepolia-dev`,
  })

  process.exit(0)
}

genCalldata()
