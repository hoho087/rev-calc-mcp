import { describe, expect, it } from "vitest";
import { packInt, signExtend, toSigned, unpackInt } from "../src/lib/integer.js";
import { alignDown, alignUp, pageOffset } from "../src/lib/align.js";
import { rel32 } from "../src/lib/branch.js";
import { makeJmpAbs64, makeJmpRel32, makeNop } from "../src/lib/patch.js";
import { decodeHresult, decodeIoctl, decodeMemoryAllocationType, encodeIoctl } from "../src/lib/windows.js";
import { crc32, internetChecksum } from "../src/lib/data.js";
import { analyzeInlineHookBasic, disasmBytes, instructionLengths } from "../src/lib/disasm.js";
import { base64Encode, hexEncode } from "../src/lib/encoding.js";
import { cyclicCreateDeBruijn, cyclicFindDeBruijn, glibcChunkSize, glibcTcacheIndex, p64, u64 } from "../src/lib/pwn.js";

describe("integer helpers", () => {
  it("packs/unpacks little endian integers", () => {
    expect(packInt("0x12345678", 32, "little").bytes_hex).toBe("78 56 34 12");
    expect(unpackInt("78 56 34 12", "little").value_hex).toBe("0x12345678");
  });

  it("converts signedness", () => {
    expect(toSigned("0xffffffff", 32).value_dec).toBe("-1");
    expect(signExtend("0x80", 8, 64).signed_dec).toBe("-128");
  });
});

describe("alignment and branch helpers", () => {
  it("aligns addresses", () => {
    expect(alignUp("0x1234", "0x1000").result_hex).toBe("0x2000");
    expect(alignDown("0x1234", "0x1000").result_hex).toBe("0x1000");
    expect(pageOffset("0x12345678").offset_hex).toBe("0x678");
  });

  it("calculates rel32", () => {
    expect(rel32("0x1000", "0x2000").displacement_hex).toBe("0x00000ffb");
    expect(makeJmpRel32("0x1000", "0x2000").bytes_hex).toBe("e9 fb 0f 00 00");
    expect(makeJmpAbs64("0x1122334455667788").bytes_hex).toBe("48 b8 88 77 66 55 44 33 22 11 ff e0");
    expect(makeNop(5).bytes_hex).toBe("0f 1f 44 00 00");
  });
});

describe("windows and data helpers", () => {
  it("encodes and decodes ioctl", () => {
    const encoded = encodeIoctl("0x22", "0x800", 3, 0);
    expect(encoded.code_hex).toBe("0x00222003");
    expect(decodeIoctl("0x222003").method_name).toBe("METHOD_NEITHER");
    expect(decodeMemoryAllocationType("0x3000").decoded.map((x) => x.name)).toEqual(["MEM_COMMIT", "MEM_RESERVE"]);
    expect(decodeHresult("0x80070005").win32_error?.name).toBe("ERROR_ACCESS_DENIED");
  });

  it("calculates checksums", () => {
    expect(crc32("31 32 33 34 35 36 37 38 39").crc32_hex).toBe("0xcbf43926");
    expect(internetChecksum("00 01 f2 03 f4 f5 f6 f7").checksum_hex).toBe("0x220d");
  });
});

describe("encoding and pwn helpers", () => {
  it("converts input formats explicitly", () => {
    expect(hexEncode("hi").output).toBe("6869");
    expect(base64Encode("6869", "hex").output).toBe("aGk=");
  });

  it("packs/unpacks pwn integers and calculates heap helpers", () => {
    expect(p64("0x1122334455667788").bytes_hex).toBe("88 77 66 55 44 33 22 11");
    expect(u64("88 77 66 55 44 33 22 11").unsigned_hex).toBe("0x1122334455667788");
    expect(glibcChunkSize("0x18").chunk_size_hex).toBe("0x20");
    expect(glibcTcacheIndex("0x18").tcache_index).toBe("0");
  });

  it("supports De Bruijn cyclic patterns", () => {
    const pattern = cyclicCreateDeBruijn(32, "abcd", 3).ascii;
    const needle = pattern.slice(5, 8);
    expect(cyclicFindDeBruijn(needle, 64, "abcd", 3).offset).toBe(5);
  });
});

describe("disasm helpers", () => {
  it("disassembles bytes and reports instruction lengths", () => {
    const decoded = disasmBytes({ bytes: "55 48 89 e5 e8 f7 0f 00 00", bitness: 64, ip: "0x1000" });
    expect(decoded.instructions.map((i) => i.length)).toEqual([1, 3, 5]);
    expect(decoded.instructions[0].text).toBe("push rbp");
    expect(decoded.instructions[2].branch_target_hex).toBe("0x2000");

    expect(instructionLengths({ bytes: "55 48 89 e5 e8 f7 0f 00 00", bitness: 64 }).lengths).toEqual([1, 3, 5]);
  });

  it("detects RIP-relative risk in inline hooks", () => {
    const analysis = analyzeInlineHookBasic({
      src: "0x1000",
      target: "0x2000",
      bytes: "48 8b 05 18 57 0a 00 90",
      bitness: 64,
      patch_length: 5,
    });
    expect(analysis.overwrite.overwrite_len).toBe(7);
    expect(analysis.rip_relative_risk).toBe(true);
  });
});
