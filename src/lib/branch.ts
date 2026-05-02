import { assertRange, formatHex, parseInteger, toUnsignedN } from "./common.js";

function rel(srcInput: string | number, targetInput: string | number, instrLen: number, bits: 8 | 32) {
  const src = parseInteger(srcInput, "src");
  const target = parseInteger(targetInput, "target");
  const displacement = target - (src + BigInt(instrLen));
  assertRange(displacement, bits, true, "relative displacement");
  return {
    displacement: displacement.toString(),
    displacement_hex: formatHex(toUnsignedN(displacement, bits), bits / 8),
    src_hex: formatHex(src),
    target_hex: formatHex(target),
    next_ip_hex: formatHex(src + BigInt(instrLen)),
    bits,
    instr_len: instrLen,
  };
}

export function rel8(src: string | number, target: string | number, instrLen = 2) {
  return rel(src, target, instrLen, 8);
}

export function rel32(src: string | number, target: string | number, instrLen = 5) {
  return rel(src, target, instrLen, 32);
}

export function checkRelRange(srcInput: string | number, targetInput: string | number, bits: 8 | 32, instrLen?: number) {
  const src = parseInteger(srcInput, "src");
  const target = parseInteger(targetInput, "target");
  const len = instrLen ?? (bits === 8 ? 2 : 5);
  const displacement = target - (src + BigInt(len));
  const min = -(1n << BigInt(bits - 1));
  const max = (1n << BigInt(bits - 1)) - 1n;
  const reachable = displacement >= min && displacement <= max;
  return {
    reachable,
    displacement: displacement.toString(),
    displacement_hex_unsigned: formatHex(toUnsignedN(displacement, bits), bits / 8),
    min: min.toString(),
    max: max.toString(),
    bits,
    instr_len: len,
  };
}
