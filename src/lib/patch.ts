import { assertRange, bytesToHex, parseInteger, toUnsignedN } from "./common.js";
import { rel32 } from "./branch.js";

function u16le(value: bigint) {
  if (value < 0n || value > 0xffffn) throw new Error("imm16 must be in range 0..0xffff");
  return [Number(value & 0xffn), Number((value >> 8n) & 0xffn)];
}

function u32le(value: bigint) {
  const u = toUnsignedN(value, 32);
  return [0, 8, 16, 24].map((shift) => Number((u >> BigInt(shift)) & 0xffn));
}

function u64le(value: bigint) {
  assertRange(value, 64, false, "imm64");
  return [0, 8, 16, 24, 32, 40, 48, 56].map((shift) => Number((value >> BigInt(shift)) & 0xffn));
}

function result(bytes: Uint8Array, extra: Record<string, unknown> = {}) {
  return { ...extra, length: bytes.length, bytes_hex: bytesToHex(bytes), bytes_hex_compact: bytesToHex(bytes, false) };
}

export function makeJmpRel32(src: string | number, target: string | number) {
  const r = rel32(src, target, 5);
  const disp = parseInteger(r.displacement, "displacement");
  const bytes = Uint8Array.from([0xe9, ...u32le(disp)]);
  return result(bytes, r);
}

export function makeCallRel32(src: string | number, target: string | number) {
  const r = rel32(src, target, 5);
  const disp = parseInteger(r.displacement, "displacement");
  const bytes = Uint8Array.from([0xe8, ...u32le(disp)]);
  return result(bytes, r);
}

const intelNops: number[][] = [
  [],
  [0x90],
  [0x66, 0x90],
  [0x0f, 0x1f, 0x00],
  [0x0f, 0x1f, 0x40, 0x00],
  [0x0f, 0x1f, 0x44, 0x00, 0x00],
  [0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00],
  [0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00],
  [0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
  [0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
];

export function makeNop(length: number, style: "single" | "intel" = "intel") {
  if (!Number.isInteger(length) || length < 0) throw new Error("length must be a non-negative integer");
  if (style === "single") return result(new Uint8Array(length).fill(0x90), { style });
  if (style !== "intel") throw new Error("style must be 'single' or 'intel'");
  const out: number[] = [];
  let remaining = length;
  while (remaining > 0) {
    const n = Math.min(remaining, 9);
    out.push(...intelNops[n]);
    remaining -= n;
  }
  return result(Uint8Array.from(out), { style });
}

export function makeInt3(length: number) {
  if (!Number.isInteger(length) || length < 0) throw new Error("length must be a non-negative integer");
  const bytes = new Uint8Array(length).fill(0xcc);
  return { length, bytes_hex: bytesToHex(bytes), bytes_hex_compact: bytesToHex(bytes, false) };
}

export function makeRet() {
  return { bytes_hex: "c3", mnemonic: "ret" };
}

export function makeRetImm16(imm16Input: string | number) {
  const imm16 = parseInteger(imm16Input, "imm16");
  const bytes = Uint8Array.from([0xc2, ...u16le(imm16)]);
  return result(bytes, { imm16: imm16.toString(), mnemonic: `ret ${imm16}` });
}

export function makeJmpAbs64(targetInput: string | number, register: "rax" = "rax") {
  if (register !== "rax") throw new Error("phase-1 absolute jump supports register='rax' only");
  const target = parseInteger(targetInput, "target");
  const bytes = Uint8Array.from([0x48, 0xb8, ...u64le(target), 0xff, 0xe0]);
  return result(bytes, {
    target: target.toString(),
    clobbers: [register],
    mnemonic: `mov rax, ${target.toString(16)}h; jmp rax`,
    note: "x64 absolute jump; useful when rel32 cannot reach; clobbers RAX unless wrapped in a preserving stub",
  });
}

export function makeCallAbs64(targetInput: string | number, register: "rax" = "rax") {
  if (register !== "rax") throw new Error("phase-1 absolute call supports register='rax' only");
  const target = parseInteger(targetInput, "target");
  const bytes = Uint8Array.from([0x48, 0xb8, ...u64le(target), 0xff, 0xd0]);
  return result(bytes, {
    target: target.toString(),
    clobbers: [register],
    mnemonic: `mov rax, ${target.toString(16)}h; call rax`,
    note: "x64 absolute call; clobbers RAX unless wrapped in a preserving stub",
  });
}
