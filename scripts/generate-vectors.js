/**
 * Regenerates the golden vectors + .NET e2e fixture using the AUTHORITATIVE
 * .NET generator (dotnet/DotNetGoldenVectors), which compiles the
 * warehouse-management-server sources directly. The legacy JS/keccak vector
 * generator is retired (vectors/golden-vectors.json and dotnet/CanonicalVectors
 * remain as legacy artifacts of the superseded V3 protocol).
 *
 *   node scripts/generate-vectors.js                 (vectors + e2e fixture)
 *   node scripts/generate-vectors.js --vectors-only
 *   node scripts/generate-vectors.js --e2e-only
 */
const { spawnSync } = require("child_process");
const path = require("path");

const repoRoot = path.join(__dirname, "..");

function runDotnet(args) {
  const result = spawnSync(
    "dotnet",
    ["run", "--project", path.join("dotnet", "DotNetGoldenVectors"), "--", ...args],
    { cwd: repoRoot, stdio: "inherit" }
  );
  if (result.error) throw result.error;
  if (result.status !== 0) process.exit(result.status === null ? 1 : result.status);
}

const vectorsOnly = process.argv.includes("--vectors-only");
const e2eOnly = process.argv.includes("--e2e-only");

if (!e2eOnly) runDotnet(["vectors", path.join("vectors", "dotnet-golden-vectors.json")]);
if (!vectorsOnly) runDotnet(["e2e", path.join("test", "fixtures", "e2e-dotnet-fixture.json")]);

console.log("Golden vectors regenerated from the authoritative .NET sources.");
