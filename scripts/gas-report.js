const { spawnSync } = require("child_process");

const hardhatCli = require.resolve("hardhat/internal/cli/cli");
const result = spawnSync(process.execPath, [hardhatCli, "test"], {
  stdio: "inherit",
  env: { ...process.env, REPORT_GAS: "1" }
});
if (result.error) console.error(result.error);
process.exit(result.status === null ? 1 : result.status);
