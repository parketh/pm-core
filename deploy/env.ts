import 'dotenv/config'

interface Env {
  DEPLOYER_PRIVATE_KEY: string
  ADMIN_PM_PUBKEY_X: string
  ADMIN_PM_PUBKEY_Y: string
  ALICE_PRIVATE_KEY: string
  ALICE_PM_PRIVKEY: string
  BOB_PRIVATE_KEY: string
  BOB_PM_PRIVKEY: string
  WITHDRAW_FEE_BPS: number
  SIMULATE: boolean
}

const requiredEnvVars = [
  'DEPLOYER_PRIVATE_KEY',
  'ADMIN_PM_PUBKEY_X',
  'ADMIN_PM_PUBKEY_Y',
  'ALICE_PRIVATE_KEY',
  'ALICE_PM_PRIVKEY',
  'BOB_PRIVATE_KEY',
  'BOB_PM_PRIVKEY',
  'WITHDRAW_FEE_BPS',
  'SIMULATE',
] as const

requiredEnvVars.forEach((envVar) => {
  if (!process.env[envVar]) {
    throw new Error(`Environment variable ${envVar} is not set`)
  }
})

export const env: Env = {
  DEPLOYER_PRIVATE_KEY: process.env.DEPLOYER_PRIVATE_KEY!,
  ADMIN_PM_PUBKEY_X: process.env.ADMIN_PM_PUBKEY_X!,
  ADMIN_PM_PUBKEY_Y: process.env.ADMIN_PM_PUBKEY_Y!,
  ALICE_PRIVATE_KEY: process.env.ALICE_PRIVATE_KEY!,
  ALICE_PM_PRIVKEY: process.env.ALICE_PM_PRIVKEY!,
  BOB_PRIVATE_KEY: process.env.BOB_PRIVATE_KEY!,
  BOB_PM_PRIVKEY: process.env.BOB_PM_PRIVKEY!,
  WITHDRAW_FEE_BPS: parseInt(process.env.WITHDRAW_FEE_BPS!),
  SIMULATE: process.env.SIMULATE === 'true',
}
