import 'dotenv/config'
import fs from 'fs'
import path from 'path'
import { ethers } from 'ethers'
import { env } from './env'

const deployContracts = async () => {
  // setup provider
  const provider = new ethers.providers.JsonRpcProvider('https://sepolia.base.org')
  const deployer = new ethers.Wallet(env.DEPLOYER_PRIVATE_KEY, provider)

  // print deployer balance
  const balance = await deployer.getBalance()
  console.log(`Deployer balance: ${ethers.utils.formatEther(balance)} ETH\n`)

  // import contracts
  const PrivateETH = await getContractFactory('PrivateETH', deployer)
  const Register = await getContractFactory('RegisterVerifier', deployer)
  const Send = await getContractFactory('SendVerifier', deployer)
  const Accept = await getContractFactory('AcceptVerifier', deployer)
  const Cancel = await getContractFactory('CancelVerifier', deployer)
  const Wrap = await getContractFactory('WrapVerifier', deployer)
  const Unwrap = await getContractFactory('UnwrapVerifier', deployer)
  const Reveal = await getContractFactory('RevealVerifier', deployer)
  const RevealTo = await getContractFactory('RevealToVerifier', deployer)

  // deploy contracts
  const register = await sendOrSimulateTx(provider, Register, 'RegisterVerifier', [], env.SIMULATE)
  await wait(3000)
  const send = await sendOrSimulateTx(provider, Send, 'SendVerifier', [], env.SIMULATE)
  await wait(3000)
  const accept = await sendOrSimulateTx(provider, Accept, 'AcceptVerifier', [], env.SIMULATE)
  await wait(3000)
  const cancel = await sendOrSimulateTx(provider, Cancel, 'CancelVerifier', [], env.SIMULATE)
  await wait(3000)
  const wrap = await sendOrSimulateTx(provider, Wrap, 'WrapVerifier', [], env.SIMULATE)
  await wait(3000)
  const unwrap = await sendOrSimulateTx(provider, Unwrap, 'UnwrapVerifier', [], env.SIMULATE)
  await wait(3000)
  const reveal = await sendOrSimulateTx(provider, Reveal, 'RevealVerifier', [], env.SIMULATE)
  await wait(3000)
  const revealTo = await sendOrSimulateTx(provider, RevealTo, 'RevealToVerifier', [], env.SIMULATE)
  await wait(3000)
  if (!register || !send || !accept || !cancel || !wrap || !unwrap || !reveal || !revealTo) {
    throw new Error(env.SIMULATE ? 'Simulated deploy verifiers' : 'Failed to deploy verifiers')
  }
  await sendOrSimulateTx(
    provider,
    PrivateETH,
    'PrivateETH',
    [
      deployer.address, // use deployer as admin
      { x: env.ADMIN_PM_PUBKEY_X, y: env.ADMIN_PM_PUBKEY_Y },
      register.address,
      send.address,
      accept.address,
      cancel.address,
      wrap.address,
      unwrap.address,
      reveal.address,
      revealTo.address,
      env.WITHDRAW_FEE_BPS,
    ],
    env.SIMULATE,
  )
}

const getContractFactory = async (contractName: string, wallet: ethers.Wallet) => {
  const contractFilePath = path.resolve(
    __dirname,
    `../out/${contractName}.sol/${contractName}.json`,
  )
  const contractFile = fs.readFileSync(contractFilePath)
  const contract = JSON.parse(contractFile.toString())
  return new ethers.ContractFactory(contract.abi, contract.bytecode, wallet)
}

const sendOrSimulateTx = async (
  provider: ethers.providers.JsonRpcProvider,
  factory: ethers.ContractFactory,
  contractName: string,
  constructorArgs: any[],
  simulate: boolean,
) => {
  if (simulate) {
    console.log(`Simulating deploy ${contractName}...`)
    const deployTx = factory.getDeployTransaction(...constructorArgs)
    const gasEstimate = await provider.estimateGas(deployTx)
    const gasPrice = await provider.getGasPrice()
    const estimatedCost = gasEstimate.mul(gasPrice)
    console.log(`Est. gas cost: ${ethers.utils.formatUnits(estimatedCost, 'ether')} ETH\n`)
    return null
  } else {
    console.log(`Deploying ${contractName}...`)
    const contract = await factory.deploy(...constructorArgs)
    console.log(`Transaction sent: ${contract.deployTransaction.hash}`)
    await contract.deployed()
    await contract.deployTransaction.wait()
    console.log(`Deployed to: ${contract.address.toLowerCase()}\n`)
    return contract
  }
}

const wait = async (ms: number) => {
  await new Promise((resolve) => setTimeout(resolve, ms))
}

deployContracts()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(error)
    process.exit(1)
  })
