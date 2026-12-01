// Prints the principal of the requester key (a PEM file) that the registry must allow:
//   node requester-principal.mjs <requester.pem>
import { readFileSync } from "node:fs";
import { identityFromPem } from "../../sdk/js/dist/src/index.js";

console.log(identityFromPem(readFileSync(process.argv[2], "utf8")).getPrincipal().toText());
