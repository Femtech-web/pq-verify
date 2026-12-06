import type { DeployFunction } from "hardhat-deploy/types";

const deploy: DeployFunction = async (hre) => {
  const { deployer } = await hre.getNamedAccounts();
  const pqAccount = process.env.PQ_ACCOUNT;
  const viewer = process.env.FHE_VIEWER;
  if (!pqAccount || !viewer)
    throw new Error(
      "Set PQ_ACCOUNT and FHE_VIEWER; this script does not create signing keys",
    );
  await hre.deployments.deploy("ConfidentialCounter", {
    from: deployer,
    args: [pqAccount, viewer],
    log: true,
  });
};
deploy.tags = ["ConfidentialCounter"];
export default deploy;
