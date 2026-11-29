// Supply chain guard, run in CI: every dependency is pinned to an exact version, and every package in the lockfile comes
// from the npm registry with a sha512 integrity hash, so `npm ci` can only install the bytes that were reviewed.
import { readFileSync } from "node:fs";

const read = (name) => JSON.parse(readFileSync(new URL(`../${name}`, import.meta.url), "utf8"));
const manifest = read("package.json");
const lock = read("package-lock.json");
const problems = [];

for (const section of ["dependencies", "devDependencies", "overrides"]) {
  for (const [name, version] of Object.entries(manifest[section] ?? {})) {
    if (!/^\d+\.\d+\.\d+$/.test(version)) problems.push(`package.json ${section}: ${name} is "${version}", not an exact version`);
  }
}

const packages = Object.entries(lock.packages).filter(([path]) => path !== "");
for (const [path, entry] of packages) {
  if (!entry.resolved?.startsWith("https://registry.npmjs.org/")) problems.push(`${path}: not resolved from registry.npmjs.org`);
  if (!/^sha512-[A-Za-z0-9+/]+=*$/.test(entry.integrity ?? "")) problems.push(`${path}: no sha512 integrity hash`);
}

if (problems.length > 0) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`${packages.length} locked packages, all from registry.npmjs.org with sha512 integrity; every dependency pinned`);
