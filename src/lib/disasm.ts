import { checkRelRange } from "./branch.js";
import { bytesToHex, formatHex, parseHexBytes, parseInteger } from "./common.js";
import {
  Decoder,
  DecoderOptions,
  Formatter,
  FormatterSyntax,
  Instruction,
} from "iced-x86";

export type DisasmSyntax = "nasm" | "masm" | "gas" | "intel";

function syntaxToIced(syntax: DisasmSyntax): FormatterSyntax {
  switch (syntax) {
    case "gas":
      return FormatterSyntax.Gas;
    case "intel":
      return FormatterSyntax.Intel;
    case "masm":
      return FormatterSyntax.Masm;
    case "nasm":
      return FormatterSyntax.Nasm;
    default:
      throw new Error("syntax must be one of: nasm, masm, gas, intel");
  }
}

function assertBitness(bitness: number) {
  if (bitness !== 16 && bitness !== 32 && bitness !== 64) throw new Error("bitness must be 16, 32, or 64");
}

function branchTarget(instr: Instruction): bigint | undefined {
  if (instr.isCallNear || instr.isJccShortOrNear || instr.isJcxShort || instr.isJmpShortOrNear || instr.isLoop || instr.isLoopcc) {
    return instr.nearBranch64;
  }
  return undefined;
}

export function disasmBytes(args: {
  bytes: string;
  bitness?: number;
  ip?: string | number;
  syntax?: DisasmSyntax;
}) {
  const bytes = parseHexBytes(args.bytes);
  const bitness = args.bitness ?? 64;
  assertBitness(bitness);
  const baseIp = parseInteger(args.ip ?? "0", "ip");
  const formatter = new Formatter(syntaxToIced(args.syntax ?? "nasm"));
  formatter.digitSeparator = "";
  const decoder = new Decoder(bitness, bytes, DecoderOptions.None);
  decoder.ip = baseIp;
  const instructions = decoder.decodeAll();
  try {
    const decoded = instructions.map((instr) => {
      const start = Number(instr.ip - baseIp);
      const instrBytes = bytes.slice(start, start + instr.length);
      const target = branchTarget(instr);
      return {
        ip: instr.ip.toString(),
        ip_hex: formatHex(instr.ip),
        bytes_hex: bytesToHex(instrBytes),
        length: instr.length,
        text: formatter.format(instr),
        is_invalid: instr.isInvalid,
        is_branch: target !== undefined,
        branch_target: target?.toString(),
        branch_target_hex: target === undefined ? undefined : formatHex(target),
        is_rip_relative: instr.isIpRelMemoryOperand,
        rip_relative_address: instr.isIpRelMemoryOperand ? instr.ipRelMemoryAddress.toString() : undefined,
        rip_relative_address_hex: instr.isIpRelMemoryOperand ? formatHex(instr.ipRelMemoryAddress) : undefined,
      };
    });
    return { bitness, ip: baseIp.toString(), ip_hex: formatHex(baseIp), syntax: args.syntax ?? "nasm", instructions: decoded };
  } finally {
    instructions.forEach((i) => i.free());
    formatter.free();
    decoder.free();
  }
}

export function instructionLengths(args: {
  bytes: string;
  bitness?: number;
  ip?: string | number;
}) {
  const decoded = disasmBytes({ bytes: args.bytes, bitness: args.bitness, ip: args.ip, syntax: "nasm" });
  return {
    lengths: decoded.instructions.map((i) => i.length),
    total_length: decoded.instructions.reduce((sum, i) => sum + i.length, 0),
    instruction_count: decoded.instructions.length,
    instructions: decoded.instructions.map((i) => ({ ip_hex: i.ip_hex, length: i.length, text: i.text })),
  };
}

export function calcOverwriteLen(lengths: number[], patchLength: number) {
  if (!Number.isInteger(patchLength) || patchLength <= 0) throw new Error("patch_length must be a positive integer");
  let total = 0;
  let count = 0;
  for (const len of lengths) {
    if (!Number.isInteger(len) || len <= 0) throw new Error("instruction lengths must be positive integers");
    total += len;
    count++;
    if (total >= patchLength) {
      return { ok: true, overwrite_len: total, instruction_count: count, patch_length: patchLength, padding_needed: total - patchLength };
    }
  }
  return { ok: false, overwrite_len: total, instruction_count: count, patch_length: patchLength, reason: "not enough instruction bytes supplied" };
}

export function checkPatchBoundary(lengths: number[], patchLength: number) {
  const r = calcOverwriteLen(lengths, patchLength);
  return {
    ...r,
    cuts_instruction: r.ok ? r.padding_needed !== 0 : true,
    boundary_exact: r.ok ? r.padding_needed === 0 : false,
  };
}

export function analyzeInlineHookBasic(args: {
  src: string | number;
  target: string | number;
  instruction_lengths?: number[];
  bytes?: string;
  bitness?: number;
  patch_length?: number;
  rip_relative_instruction_indexes?: number[];
}) {
  const patchLength = args.patch_length ?? 5;
  const decoded = args.bytes
    ? disasmBytes({ bytes: args.bytes, bitness: args.bitness ?? 64, ip: args.src, syntax: "nasm" }).instructions
    : undefined;
  const lengths = args.instruction_lengths ?? decoded?.map((i) => i.length);
  if (!lengths) throw new Error("Either instruction_lengths or bytes must be supplied");
  const range = checkRelRange(args.src, args.target, 32, 5);
  const overwrite = calcOverwriteLen(lengths, patchLength);
  const boundary = checkPatchBoundary(lengths, patchLength);
  const autoRip = decoded
    ?.slice(0, overwrite.instruction_count)
    .map((i, idx) => ({ idx, is_rip_relative: i.is_rip_relative }))
    .filter((x) => x.is_rip_relative)
    .map((x) => x.idx) ?? [];
  const rip = [...new Set([...(args.rip_relative_instruction_indexes ?? []), ...autoRip])];
  const overwritten = decoded?.slice(0, overwrite.instruction_count);
  const branchLike = overwritten
    ?.map((i, idx) => ({ idx, instruction: i }))
    .filter((x) => x.instruction.is_branch) ?? [];
  const relocationNeeded = rip.length > 0 || branchLike.length > 0;
  const rel32Reachable = range.reachable;
  return {
    rel32_reachable: rel32Reachable,
    rel32: range,
    overwrite,
    boundary,
    rip_relative_risk: rip.length > 0,
    rip_relative_instruction_indexes: rip,
    branch_in_overwrite_risk: branchLike.length > 0,
    branch_like_instruction_indexes: branchLike.map((x) => x.idx),
    relocation_needed: relocationNeeded,
    decoded_overwritten_instructions: overwritten,
    suggested_patch: rel32Reachable
      ? "patch_make_jmp_rel32"
      : "patch_make_jmp_abs64 (12 bytes: mov rax, imm64; jmp rax; clobbers RAX)",
    trampoline_skeleton: relocationNeeded
      ? [
          "1. Copy overwritten full instructions to executable trampoline memory.",
          "2. Relocate/fix RIP-relative memory operands and relative branches/calls inside copied instructions.",
          "3. Append jump from trampoline_end back to original_address + overwrite_len.",
          "4. Patch original entry with selected jump stub and pad remaining bytes with NOPs.",
        ]
      : [
          "1. Copy overwritten full instructions to executable trampoline memory.",
          "2. Append jump from trampoline_end back to original_address + overwrite_len.",
          "3. Patch original entry with selected jump stub and pad remaining bytes with NOPs.",
        ],
    notes: [
      ...(rip.length > 0 ? ["RIP-relative instructions in overwritten range may need relocation/fixups in trampoline"] : []),
      ...(branchLike.length > 0 ? ["Relative branch/call inside overwritten range may need target-preserving relocation"] : []),
      ...(!rel32Reachable ? ["rel32 cannot reach target; use an absolute stub or nearby code cave"] : []),
    ],
  };
}
