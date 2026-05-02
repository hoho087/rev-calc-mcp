import { formatHex, parseInteger } from "./common.js";

export function bitTest(valueInput: string | number, bit: number) {
  if (!Number.isInteger(bit) || bit < 0) throw new Error("bit must be a non-negative integer");
  const value = parseInteger(valueInput, "value");
  const set = ((value >> BigInt(bit)) & 1n) === 1n;
  return { set, bit, value: value.toString(), value_hex: formatHex(value) };
}

export function extractBits(valueInput: string | number, start: number, length: number) {
  if (!Number.isInteger(start) || start < 0) throw new Error("start must be a non-negative integer");
  if (!Number.isInteger(length) || length <= 0) throw new Error("length must be a positive integer");
  const value = parseInteger(valueInput, "value");
  const mask = (1n << BigInt(length)) - 1n;
  const result = (value >> BigInt(start)) & mask;
  return {
    result: result.toString(),
    result_hex: formatHex(result),
    start,
    length,
    mask_hex: formatHex(mask),
  };
}

export type FlagEntry = { name: string; value: string | number; description?: string };

export function decodeFlags(valueInput: string | number, flags: FlagEntry[]) {
  const value = parseInteger(valueInput, "value");
  const decoded = flags
    .map((f) => ({ ...f, parsed: parseInteger(f.value, `flag ${f.name}`) }))
    .filter((f) => (value & f.parsed) === f.parsed && f.parsed !== 0n)
    .map((f) => ({ name: f.name, value: f.parsed.toString(), value_hex: formatHex(f.parsed), description: f.description }));
  const knownMask = flags.reduce((acc, f) => acc | parseInteger(f.value, `flag ${f.name}`), 0n);
  const unknown = value & ~knownMask;
  return {
    value: value.toString(),
    value_hex: formatHex(value),
    decoded,
    unknown_bits: unknown.toString(),
    unknown_bits_hex: formatHex(unknown),
  };
}
