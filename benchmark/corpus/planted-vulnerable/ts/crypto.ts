import * as crypto from "crypto";
import jwt from "jsonwebtoken";

export function run(payload: object, key: string): void {
  crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }); // marker: ts-rsa
  crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }); // marker: ts-ec
  crypto.createHash("sha1"); // marker: ts-sha1
  crypto.createHash("md5"); // marker: ts-md5
  jwt.sign(payload, key, { algorithm: "RS256" }); // marker: ts-rs256
}
