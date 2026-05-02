import { Buffer } from "node:buffer";

export type IntInput = string | number | bigint;
export type Endian = "little" | "big";

export function parseInteger(value: IntInput, field = "value"): bigint {
  if (typeof value === "bigint") return value;
  if (typeof value === "number") {
    if (!Number.isInteger(value)) throw new Error(`${field} must be an integer`);
    if (!Number.isSafeInteger(value)) {
      throw new Error(`${field} is outside Number safe range; pass it as a string instead`);
    }
    return BigInt(value);
  }

  const s = value.trim().replace(/_/g, "");
  if (!s) throw new Error(`${field} is empty`);
  if (/^-?0x[0-9a-f]+$/i.test(s) || /^-?[0-9]+$/.test(s)) return BigInt(s);
  throw new Error(`${field} must be decimal or 0x-prefixed hex integer`);
}

export function assertBits(bits: number, field = "bits"): void {
  if (!Number.isInteger(bits) || bits <= 0) throw new Error(`${field} must be a positive integer`);
}

export function maskForBits(bits: number): bigint {
  assertBits(bits);
  return (1n << BigInt(bits)) - 1n;
}

export function toUnsignedN(value: bigint, bits: number): bigint {
  return value & maskForBits(bits);
}

export function toSignedN(value: bigint, bits: number): bigint {
  assertBits(bits);
  const masked = toUnsignedN(value, bits);
  const signBit = 1n << BigInt(bits - 1);
  return (masked & signBit) !== 0n ? masked - (1n << BigInt(bits)) : masked;
}

export function assertRange(value: bigint, bits: number, signed = false, field = "value"): void {
  assertBits(bits);
  const min = signed ? -(1n << BigInt(bits - 1)) : 0n;
  const max = signed ? (1n << BigInt(bits - 1)) - 1n : maskForBits(bits);
  if (value < min || value > max) {
    throw new Error(`${field} ${value} is outside ${signed ? "signed" : "unsigned"} ${bits}-bit range [${min}, ${max}]`);
  }
}

export function formatHex(value: bigint, minBytes = 0): string {
  const negative = value < 0n;
  const abs = negative ? -value : value;
  let h = abs.toString(16);
  const minNibbles = minBytes * 2;
  if (minNibbles > 0) h = h.padStart(minNibbles, "0");
  return `${negative ? "-0x" : "0x"}${h}`;
}

export function parseHexBytes(input: string, field = "bytes"): Uint8Array {
  let s = input.trim();
  if (!s) return new Uint8Array();
  s = s
    .replace(/\\x/gi, "")
    .replace(/0x/gi, "")
    .replace(/[,:\s_-]/g, "");
  if (s.length % 2 !== 0) s = `0${s}`;
  if (!/^[0-9a-f]*$/i.test(s)) throw new Error(`${field} must be a hex byte string`);
  return Uint8Array.from(Buffer.from(s, "hex"));
}

export function bytesToHex(bytes: Uint8Array, spaced = true): string {
  const h = Buffer.from(bytes).toString("hex");
  if (!spaced) return h;
  return h.replace(/../g, "$& ").trim();
}

export function jsonText(value: unknown): { content: Array<{ type: "text"; text: string }> } {
  return {
    content: [
      {
        type: "text",
        text: JSON.stringify(
          value,
          (_key, v) => (typeof v === "bigint" ? v.toString() : v),
          2,
        ),
      },
    ],
  };
}

export function intResult(value: bigint, opts: { bits?: number; label?: string } = {}) {
  const minBytes = opts.bits ? Math.ceil(opts.bits / 8) : 0;
  return {
    [opts.label ?? "value"]: value.toString(),
    hex: formatHex(value, minBytes),
  };
}

export function normalizeEndian(endian: string): Endian {
  if (endian !== "little" && endian !== "big") throw new Error("endian must be 'little' or 'big'");
  return endian;
}
