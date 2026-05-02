import {
  assertBits,
  assertRange,
  bytesToHex,
  Endian,
  formatHex,
  maskForBits,
  parseHexBytes,
  parseInteger,
  toSignedN,
  toUnsignedN,
} from "./common.js";

export function packInt(valueInput: string | number, bits: number, endian: Endian, signed = false) {
  assertBits(bits);
  if (bits % 8 !== 0) throw new Error("bits must be a multiple of 8 for byte packing");
  const byteLen = bits / 8;
  const value = parseInteger(valueInput);
  assertRange(value, bits, signed);
  let u = signed ? toUnsignedN(value, bits) : value;
  const out = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i++) {
    const index = endian === "little" ? i : byteLen - 1 - i;
    out[index] = Number(u & 0xffn);
    u >>= 8n;
  }
  return {
    bytes_hex: bytesToHex(out),
    bytes_hex_compact: bytesToHex(out, false),
    value_dec: value.toString(),
    value_hex: formatHex(value, byteLen),
    bits,
    endian,
    signed,
  };
}

export function unpackInt(bytesInput: string, endian: Endian, signed = false) {
  const bytes = parseHexBytes(bytesInput);
  let u = 0n;
  const iterable = endian === "little" ? [...bytes].reverse() : [...bytes];
  for (const b of iterable) u = (u << 8n) | BigInt(b);
  const bits = bytes.length * 8;
  const value = signed ? toSignedN(u, bits) : u;
  return {
    value_dec: value.toString(),
    value_hex: formatHex(value, bytes.length),
    unsigned_dec: u.toString(),
    unsigned_hex: formatHex(u, bytes.length),
    bits,
    endian,
    signed,
  };
}

export function toSigned(valueInput: string | number, bits: number) {
  const value = toSignedN(parseInteger(valueInput), bits);
  return { value_dec: value.toString(), value_hex: formatHex(value), bits };
}

export function toUnsigned(valueInput: string | number, bits: number) {
  const value = toUnsignedN(parseInteger(valueInput), bits);
  return {
    value_dec: value.toString(),
    value_hex: formatHex(value, Math.ceil(bits / 8)),
    mask_hex: formatHex(maskForBits(bits), Math.ceil(bits / 8)),
    bits,
  };
}

export function signExtend(valueInput: string | number, fromBits: number, toBits = 64) {
  if (toBits < fromBits) throw new Error("toBits must be >= fromBits");
  const signed = toSignedN(parseInteger(valueInput), fromBits);
  const unsigned = toUnsignedN(signed, toBits);
  return {
    signed_dec: signed.toString(),
    signed_hex: formatHex(signed),
    unsigned_dec: unsigned.toString(),
    unsigned_hex: formatHex(unsigned, Math.ceil(toBits / 8)),
    from_bits: fromBits,
    to_bits: toBits,
  };
}
