import { poseidon } from '@iden3/js-crypto'
import { PublicKey } from './keypair.utils'
import {
  decryptECDH,
  decryptSelf,
  decryptSelfPacked,
  generateSecret,
  generateNullifier,
} from './ecdh.utils'
import { encryptECDH, encryptSelf, encryptSelfPacked } from './ecdh.utils'
import { utils } from 'ffjavascript'
import { generateProof } from './proof.utils'
import { toSolidityInput as toSolidityInputProof } from './proof.utils'
import { toSolidityInput as toSolidityInputKeypair } from './keypair.utils'
import { bigintToHex } from './types.utils'
import assert from 'assert'

export const prepareRegister = async (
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

  return { secret, encryptedBalance, encryptedSecret, proof, proofData, registerParams }
}

export const prepareWrap = async (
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

  return { newSecret, newEncryptedBalance, newEncryptedSecret, proof, proofData, wrapParams }
}

export const prepareSend = async (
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
    proofData,
    sendParams,
  }
}

export const prepareAccept = async (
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
    proofData,
    acceptParams,
  }
}

export const prepareCancel = async (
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
    proofData,
    cancelParams,
  }
}

export const prepareUnwrap = async (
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
    proofData,
    unwrapParams,
  }
}

export const prepareReveal = async (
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
    proofData,
  }
}

export const prepareRevealTo = async (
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
    proofData,
    reencryptedSecret,
  }
}
