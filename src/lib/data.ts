import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { parseHexBytes } from "./common.js";

export type HashAlgorithm = "md5" | "sha1" | "sha256";

function digest(buf: Uint8Array, algorithm: HashAlgorithm) {
  return createHash(algorithm).update(buf).digest("hex");
}

export function hashData(dataHex: string, algorithm: HashAlgorithm = "sha256") {
  const data = parseHexBytes(dataHex, "data");
  return { algorithm, digest: digest(data, algorithm), length: data.length };
}

export async function hashFile(path: string, algorithm: HashAlgorithm = "sha256") {
  const data = await readFile(path);
  return { algorithm, digest: digest(data, algorithm), length: data.length, path };
}

export function entropy(dataHex: string) {
  const data = parseHexBytes(dataHex, "data");
  if (data.length === 0) return { entropy: 0, length: 0 };
  const counts = new Array<number>(256).fill(0);
  for (const b of data) counts[b]++;
  let e = 0;
  for (const c of counts) {
    if (c === 0) continue;
    const p = c / data.length;
    e -= p * Math.log2(p);
  }
  return { entropy: e, length: data.length, max_entropy: 8 };
}

const crcTable = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(dataHex: string) {
  const data = parseHexBytes(dataHex, "data");
  let crc = 0xffffffff;
  for (const b of data) crc = crcTable[(crc ^ b) & 0xff] ^ (crc >>> 8);
  crc = (crc ^ 0xffffffff) >>> 0;
  return { crc32: crc, crc32_hex: `0x${crc.toString(16).padStart(8, "0")}`, length: data.length };
}

export function internetChecksum(dataHex: string) {
  const data = parseHexBytes(dataHex, "data");
  let sum = 0;
  for (let i = 0; i < data.length; i += 2) {
    const word = (data[i] << 8) + (i + 1 < data.length ? data[i + 1] : 0);
    sum += word;
    while (sum > 0xffff) sum = (sum & 0xffff) + (sum >>> 16);
  }
  const checksum = (~sum) & 0xffff;
  return { checksum, checksum_hex: `0x${checksum.toString(16).padStart(4, "0")}`, length: data.length };
}
