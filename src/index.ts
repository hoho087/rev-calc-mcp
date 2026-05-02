#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

import { jsonText, normalizeEndian } from "./lib/common.js";
import * as integer from "./lib/integer.js";
import * as align from "./lib/align.js";
import * as address from "./lib/address.js";
import * as branch from "./lib/branch.js";
import * as patch from "./lib/patch.js";
import * as bits from "./lib/bits.js";
import * as windows from "./lib/windows.js";
import * as pwn from "./lib/pwn.js";
import * as encoding from "./lib/encoding.js";
import * as data from "./lib/data.js";
import * as disasm from "./lib/disasm.js";

const intInput = z.union([z.string(), z.number()]).describe("Integer as decimal number/string or 0x-prefixed hex string; use string for large values");
const hexBytes = z.string().describe("Hex byte string, e.g. '78 56 34 12', '78563412', or '0x78563412'");
const endianSchema = z.enum(["little", "big"]).default("little");
const hashAlgorithm = z.enum(["md5", "sha1", "sha256"]).default("sha256");
const dataFormat = z.enum(["text", "hex", "base64"]);
const textEncoding = z.enum(["utf8", "utf16le", "latin1", "ascii"]).default("utf8");
const sectionSchema = z.object({
  name: z.string().optional(),
  virtualAddress: intInput,
  virtualSize: intInput,
  rawDataPtr: intInput,
  rawDataSize: intInput,
});

type Handler = (args: any) => unknown | Promise<unknown>;

function registerTool(server: McpServer, name: string, description: string, schema: z.ZodRawShape, handler: Handler) {
  server.tool(name, description, schema, async (args) => {
    try {
      return jsonText(await handler(args));
    } catch (error) {
      return {
        isError: true,
        content: [{ type: "text" as const, text: error instanceof Error ? error.message : String(error) }],
      };
    }
  });
}

export function createServer() {
  const server = new McpServer({ name: "rev-calc", version: "0.1.0" });

  registerTool(server, "integer_pack_int", "Pack integer into bytes with selected endian/width", {
    value: intInput,
    bits: z.number().int().positive(),
    endian: endianSchema,
    signed: z.boolean().default(false),
  }, ({ value, bits, endian, signed }) => integer.packInt(value, bits, normalizeEndian(endian), signed));

  registerTool(server, "integer_unpack_int", "Unpack bytes into signed/unsigned integer", {
    bytes: hexBytes,
    endian: endianSchema,
    signed: z.boolean().default(false),
  }, ({ bytes, endian, signed }) => integer.unpackInt(bytes, normalizeEndian(endian), signed));

  registerTool(server, "integer_to_signed", "Interpret unsigned value as signed N-bit integer", {
    value: intInput,
    bits: z.number().int().positive(),
  }, ({ value, bits }) => integer.toSigned(value, bits));

  registerTool(server, "integer_to_unsigned", "Convert signed value to N-bit unsigned representation", {
    value: intInput,
    bits: z.number().int().positive(),
  }, ({ value, bits }) => integer.toUnsigned(value, bits));

  registerTool(server, "integer_sign_extend", "Sign-extend a smaller signed integer to a larger width", {
    value: intInput,
    from_bits: z.number().int().positive(),
    to_bits: z.number().int().positive().default(64),
  }, ({ value, from_bits, to_bits }) => integer.signExtend(value, from_bits, to_bits));

  registerTool(server, "align_up", "Align value upward to boundary", {
    value: intInput,
    alignment: intInput,
  }, ({ value, alignment: a }) => align.alignUp(value, a));

  registerTool(server, "align_down", "Align value downward to boundary", {
    value: intInput,
    alignment: intInput,
  }, ({ value, alignment: a }) => align.alignDown(value, a));

  registerTool(server, "page_base", "Get page base address", {
    address: intInput,
    page_size: intInput.default("0x1000"),
  }, ({ address: a, page_size }) => align.pageBase(a, page_size));

  registerTool(server, "page_offset", "Get address offset inside page", {
    address: intInput,
    page_size: intInput.default("0x1000"),
  }, ({ address: a, page_size }) => align.pageOffset(a, page_size));

  registerTool(server, "address_va_to_rva", "Convert VA to RVA", {
    va: intInput,
    image_base: intInput,
  }, ({ va, image_base }) => address.vaToRva(va, image_base));

  registerTool(server, "address_rva_to_va", "Convert RVA to VA", {
    rva: intInput,
    image_base: intInput,
  }, ({ rva, image_base }) => address.rvaToVa(rva, image_base));

  registerTool(server, "address_rva_to_file_offset", "Map PE RVA to file offset via section table", {
    rva: intInput,
    sections: z.array(sectionSchema),
    strict: z.boolean().default(true),
    size_of_headers: intInput.optional(),
  }, ({ rva, sections, strict, size_of_headers }) => address.rvaToFileOffset(rva, sections, strict, size_of_headers));

  registerTool(server, "address_file_offset_to_rva", "Map PE file offset to RVA via section table", {
    file_offset: intInput,
    sections: z.array(sectionSchema),
    size_of_headers: intInput.optional(),
  }, ({ file_offset, sections, size_of_headers }) => address.fileOffsetToRva(file_offset, sections, size_of_headers));

  registerTool(server, "address_va_to_file_offset", "Map VA to PE file offset via image base and section table", {
    va: intInput,
    image_base: intInput,
    sections: z.array(sectionSchema),
    strict: z.boolean().default(true),
    size_of_headers: intInput.optional(),
  }, ({ va, image_base, sections, strict, size_of_headers }) => address.vaToFileOffset(va, image_base, sections, strict, size_of_headers));

  registerTool(server, "address_pe_parse_sections", "Parse PE headers and section table from file bytes hex", {
    file: hexBytes,
  }, ({ file }) => address.peParseSections(file));

  registerTool(server, "branch_rel8", "Calculate signed rel8 displacement", {
    src: intInput,
    target: intInput,
    instr_len: z.number().int().positive().default(2),
  }, ({ src, target, instr_len }) => branch.rel8(src, target, instr_len));

  registerTool(server, "branch_rel32", "Calculate signed rel32 displacement", {
    src: intInput,
    target: intInput,
    instr_len: z.number().int().positive().default(5),
  }, ({ src, target, instr_len }) => branch.rel32(src, target, instr_len));

  registerTool(server, "branch_check_rel_range", "Check whether rel8/rel32 branch target is reachable", {
    src: intInput,
    target: intInput,
    bits: z.union([z.literal(8), z.literal(32)]),
    instr_len: z.number().int().positive().optional(),
  }, ({ src, target, bits, instr_len }) => branch.checkRelRange(src, target, bits, instr_len));

  registerTool(server, "patch_make_jmp_rel32", "Build E9 + rel32 JMP patch bytes", {
    src: intInput,
    target: intInput,
  }, ({ src, target }) => patch.makeJmpRel32(src, target));

  registerTool(server, "patch_make_call_rel32", "Build E8 + rel32 CALL patch bytes", {
    src: intInput,
    target: intInput,
  }, ({ src, target }) => patch.makeCallRel32(src, target));

  registerTool(server, "patch_make_nop", "Build N bytes of 0x90 NOP", {
    length: z.number().int().nonnegative(),
    style: z.enum(["single", "intel"]).default("intel"),
  }, ({ length, style }) => patch.makeNop(length, style));

  registerTool(server, "patch_make_int3", "Build N bytes of 0xCC INT3", {
    length: z.number().int().nonnegative(),
  }, ({ length }) => patch.makeInt3(length));

  registerTool(server, "patch_make_ret", "Build C3 RET bytes", {}, () => patch.makeRet());

  registerTool(server, "patch_make_ret_imm16", "Build C2 imm16 RET bytes", {
    imm16: intInput,
  }, ({ imm16 }) => patch.makeRetImm16(imm16));

  registerTool(server, "patch_make_jmp_abs64", "Build x64 absolute JMP stub: mov rax, imm64; jmp rax", {
    target: intInput,
  }, ({ target }) => patch.makeJmpAbs64(target));

  registerTool(server, "patch_make_call_abs64", "Build x64 absolute CALL stub: mov rax, imm64; call rax", {
    target: intInput,
  }, ({ target }) => patch.makeCallAbs64(target));

  registerTool(server, "bits_bit_test", "Check whether a bit is set", {
    value: intInput,
    bit: z.number().int().nonnegative(),
  }, ({ value, bit }) => bits.bitTest(value, bit));

  registerTool(server, "bits_extract_bits", "Extract bit field from integer", {
    value: intInput,
    start: z.number().int().nonnegative(),
    length: z.number().int().positive(),
  }, ({ value, start, length }) => bits.extractBits(value, start, length));

  registerTool(server, "bits_decode_flags", "Decode bitmask using caller-provided flag table", {
    value: intInput,
    flags: z.array(z.object({ name: z.string(), value: intInput, description: z.string().optional() })),
  }, ({ value, flags }) => bits.decodeFlags(value, flags));

  registerTool(server, "windows_decode_page_protection", "Decode Windows PAGE_* protection flags", {
    value: intInput,
  }, ({ value }) => windows.decodePageProtection(value));

  registerTool(server, "windows_decode_section_characteristics", "Decode PE section characteristics flags", {
    value: intInput,
  }, ({ value }) => windows.decodeSectionCharacteristics(value));

  registerTool(server, "windows_decode_ioctl", "Decode Windows CTL_CODE/IOCTL", {
    code: intInput,
  }, ({ code }) => windows.decodeIoctl(code));

  registerTool(server, "windows_encode_ioctl", "Encode Windows CTL_CODE/IOCTL", {
    device_type: intInput,
    function: intInput,
    method: intInput,
    access: intInput,
  }, (a) => windows.encodeIoctl(a.device_type, a.function, a.method, a.access));

  registerTool(server, "windows_decode_memory_allocation_type", "Decode Windows MEM_* allocation/type constants", {
    value: intInput,
  }, ({ value }) => windows.decodeMemoryAllocationType(value));

  registerTool(server, "windows_decode_file_access", "Decode Windows file access / generic access mask flags", {
    value: intInput,
  }, ({ value }) => windows.decodeFileAccess(value));

  registerTool(server, "windows_decode_ntstatus", "Decode NTSTATUS severity/facility/code and common names", {
    value: intInput,
  }, ({ value }) => windows.decodeNtstatus(value));

  registerTool(server, "windows_decode_hresult", "Decode HRESULT severity/facility/code and common names", {
    value: intInput,
  }, ({ value }) => windows.decodeHresult(value));

  registerTool(server, "windows_decode_win32_error", "Decode common Win32 error codes", {
    value: intInput,
  }, ({ value }) => windows.decodeWin32Error(value));

  registerTool(server, "pwn_cyclic_create", "Create cyclic pattern for overflow offset testing", {
    length: z.number().int().nonnegative(),
  }, ({ length }) => pwn.cyclicCreate(length));

  registerTool(server, "pwn_cyclic_find", "Find offset of crash value in cyclic pattern", {
    needle: z.string(),
    max_length: z.number().int().positive().default(8192),
    endian: endianSchema,
  }, ({ needle, max_length, endian }) => pwn.cyclicFind(needle, max_length, endian));

  registerTool(server, "pwn_cyclic_create_de_bruijn", "Create pwntools-style De Bruijn cyclic pattern", {
    length: z.number().int().nonnegative(),
    alphabet: z.string().default("abcdefghijklmnopqrstuvwxyz"),
    n: z.number().int().positive().default(4),
  }, ({ length, alphabet, n }) => pwn.cyclicCreateDeBruijn(length, alphabet, n));

  registerTool(server, "pwn_cyclic_find_de_bruijn", "Find offset in pwntools-style De Bruijn cyclic pattern", {
    needle: z.string(),
    max_length: z.number().int().positive().default(8192),
    alphabet: z.string().default("abcdefghijklmnopqrstuvwxyz"),
    n: z.number().int().positive().default(4),
    endian: endianSchema,
  }, ({ needle, max_length, alphabet, n, endian }) => pwn.cyclicFindDeBruijn(needle, max_length, alphabet, n, endian));

  registerTool(server, "pwn_calc_base", "Calculate module/libc/PIE base = leak_addr - symbol_offset", {
    leak_addr: intInput,
    symbol_offset: intInput,
  }, ({ leak_addr, symbol_offset }) => pwn.calcBase(leak_addr, symbol_offset));

  registerTool(server, "pwn_calc_symbol_addr", "Calculate symbol runtime address = base + symbol_offset", {
    base: intInput,
    symbol_offset: intInput,
  }, ({ base, symbol_offset }) => pwn.calcSymbolAddr(base, symbol_offset));

  registerTool(server, "pwn_badchar_check", "Check payload hex for badchars", {
    payload: hexBytes,
    badchars: hexBytes.default("00 0a 0d"),
  }, ({ payload, badchars }) => pwn.badcharCheck(payload, badchars));

  registerTool(server, "pwn_safe_linking_encode", "Encode glibc safe-linking pointer ptr ^ (pos >> 12)", {
    ptr: intInput,
    pos: intInput,
  }, ({ ptr, pos }) => pwn.safeLinkingEncode(ptr, pos));

  registerTool(server, "pwn_safe_linking_decode", "Decode glibc safe-linking pointer encoded ^ (pos >> 12)", {
    encoded: intInput,
    pos: intInput,
  }, ({ encoded, pos }) => pwn.safeLinkingDecode(encoded, pos));

  registerTool(server, "pwn_p32", "Pack integer as little-endian uint32 bytes", {
    value: intInput,
  }, ({ value }) => pwn.p32(value));

  registerTool(server, "pwn_p64", "Pack integer as little-endian uint64 bytes", {
    value: intInput,
  }, ({ value }) => pwn.p64(value));

  registerTool(server, "pwn_u32", "Unpack little-endian uint32 bytes", {
    bytes: hexBytes,
    signed: z.boolean().default(false),
  }, ({ bytes, signed }) => pwn.u32(bytes, signed));

  registerTool(server, "pwn_u64", "Unpack little-endian uint64 bytes", {
    bytes: hexBytes,
    signed: z.boolean().default(false),
  }, ({ bytes, signed }) => pwn.u64(bytes, signed));

  registerTool(server, "pwn_glibc_chunk_size", "Calculate glibc malloc chunk size for a request size", {
    request: intInput,
    ptr_size: z.union([z.literal(4), z.literal(8)]).default(8),
  }, ({ request, ptr_size }) => pwn.glibcChunkSize(request, ptr_size));

  registerTool(server, "pwn_glibc_tcache_index", "Calculate glibc tcache bin index from request or chunk size", {
    size: intInput,
    input_kind: z.enum(["request", "chunk"]).default("request"),
    ptr_size: z.union([z.literal(4), z.literal(8)]).default(8),
  }, ({ size, input_kind, ptr_size }) => pwn.glibcTcacheIndex(size, input_kind, ptr_size));

  registerTool(server, "pwn_one_gadget_constraint_helper", "Checklist helper for one_gadget constraints", {
    constraints: z.array(z.string()),
    known_facts: z.array(z.string()).default([]),
  }, ({ constraints, known_facts }) => pwn.oneGadgetConstraintHelper(constraints, known_facts));

  registerTool(server, "encoding_hex_encode", "Encode text to hex", {
    input: z.string(),
    input_format: dataFormat.default("text"),
    text_encoding: textEncoding,
  }, ({ input, input_format, text_encoding }) => encoding.hexEncode(input, input_format, text_encoding));

  registerTool(server, "encoding_hex_decode", "Decode hex to text", {
    hex: hexBytes,
    output_format: dataFormat.default("text"),
    text_encoding: textEncoding,
  }, ({ hex, output_format, text_encoding }) => encoding.hexDecode(hex, output_format, text_encoding));

  registerTool(server, "encoding_base64_encode", "Encode text to base64", {
    input: z.string(),
    input_format: dataFormat.default("text"),
    text_encoding: textEncoding,
  }, ({ input, input_format, text_encoding }) => encoding.base64Encode(input, input_format, text_encoding));

  registerTool(server, "encoding_base64_decode", "Decode base64 to text/hex", {
    base64: z.string(),
    output_format: dataFormat.default("text"),
    text_encoding: textEncoding,
  }, ({ base64, output_format, text_encoding }) => encoding.base64Decode(base64, output_format, text_encoding));

  registerTool(server, "encoding_url_encode", "URL encode text", {
    text: z.string(),
  }, ({ text }) => encoding.urlEncode(text));

  registerTool(server, "encoding_url_decode", "URL decode text", {
    text: z.string(),
  }, ({ text }) => encoding.urlDecode(text));

  registerTool(server, "encoding_utf16le_decode", "Decode UTF-16LE bytes from hex", {
    hex: hexBytes,
  }, ({ hex }) => encoding.utf16leDecode(hex));

  registerTool(server, "encoding_xor_with_key", "XOR data bytes with repeating key", {
    data: hexBytes,
    key: hexBytes,
  }, ({ data, key }) => encoding.xorWithKey(data, key));

  registerTool(server, "encoding_xor_single_byte_bruteforce", "Bruteforce single-byte XOR and rank likely plaintext", {
    data: hexBytes,
    top: z.number().int().positive().default(10),
  }, ({ data, top }) => encoding.xorSingleByteBruteforce(data, top));

  registerTool(server, "data_hash_data", "Hash input bytes with MD5/SHA1/SHA256", {
    data: hexBytes,
    algorithm: hashAlgorithm,
  }, ({ data: d, algorithm }) => data.hashData(d, algorithm));

  registerTool(server, "data_hash_file", "Hash local file with MD5/SHA1/SHA256", {
    path: z.string(),
    algorithm: hashAlgorithm,
  }, ({ path, algorithm }) => data.hashFile(path, algorithm));

  registerTool(server, "data_entropy", "Calculate Shannon entropy for bytes", {
    data: hexBytes,
  }, ({ data: d }) => data.entropy(d));

  registerTool(server, "data_crc32", "Calculate CRC32 for bytes", {
    data: hexBytes,
  }, ({ data: d }) => data.crc32(d));

  registerTool(server, "data_internet_checksum", "Calculate one's-complement internet checksum", {
    data: hexBytes,
  }, ({ data: d }) => data.internetChecksum(d));

  registerTool(server, "disasm_disasm_bytes", "Disassemble x86/x64 bytes using iced-x86", {
    bytes: hexBytes,
    bitness: z.union([z.literal(16), z.literal(32), z.literal(64)]).default(64),
    ip: intInput.default("0"),
    syntax: z.enum(["nasm", "masm", "gas", "intel"]).default("nasm"),
  }, (args) => disasm.disasmBytes(args));

  registerTool(server, "disasm_instruction_lengths", "Decode x86/x64 instruction lengths using iced-x86", {
    bytes: hexBytes,
    bitness: z.union([z.literal(16), z.literal(32), z.literal(64)]).default(64),
    ip: intInput.default("0"),
  }, (args) => disasm.instructionLengths(args));

  registerTool(server, "disasm_calc_overwrite_len", "Calculate full-instruction overwrite length from known instruction lengths", {
    instruction_lengths: z.array(z.number().int().positive()),
    patch_length: z.number().int().positive(),
  }, ({ instruction_lengths, patch_length }) => disasm.calcOverwriteLen(instruction_lengths, patch_length));

  registerTool(server, "disasm_check_patch_boundary", "Check whether patch length cuts an instruction, given instruction lengths", {
    instruction_lengths: z.array(z.number().int().positive()),
    patch_length: z.number().int().positive(),
  }, ({ instruction_lengths, patch_length }) => disasm.checkPatchBoundary(instruction_lengths, patch_length));

  registerTool(server, "disasm_analyze_inline_hook_basic", "Basic inline hook feasibility check", {
    src: intInput,
    target: intInput,
    instruction_lengths: z.array(z.number().int().positive()).optional(),
    bytes: hexBytes.optional(),
    bitness: z.union([z.literal(16), z.literal(32), z.literal(64)]).default(64),
    patch_length: z.number().int().positive().default(5),
    rip_relative_instruction_indexes: z.array(z.number().int().nonnegative()).default([]),
  }, (args) => disasm.analyzeInlineHookBasic(args));

  return server.server;
}

async function main() {
  const transport = new StdioServerTransport();
  await createServer().connect(transport);
  console.error("rev-calc MCP server running in stdio mode");
}

main().catch((error) => {
  console.error("Server error:", error);
  process.exit(1);
});
