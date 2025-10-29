import { generatePrivateKey, getPublicKey } from '../utils/keypair.utils'
import { bigintToHex } from '../utils/types.utils'

const genKeypair = async () => {
  const privKey = await generatePrivateKey()
  const pubKey = await getPublicKey(privKey)
  console.log({
    privKey: bigintToHex(privKey),
    pubKey: { x: bigintToHex(pubKey.x), y: bigintToHex(pubKey.y) },
  })
}

genKeypair()
