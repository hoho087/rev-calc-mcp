import { bytesToHex, formatHex, parseHexBytes, parseInteger } from "./common.js";

export type Section = {
  name?: string;
  virtualAddress: string | number;
  virtualSize: string | number;
  rawDataPtr: string | number;
  rawDataSize: string | number;
};

function normSection(s: Section) {
  return {
    name: s.name ?? "",
    va: parseInteger(s.virtualAddress, "section.virtualAddress"),
    vs: parseInteger(s.virtualSize, "section.virtualSize"),
    raw: parseInteger(s.rawDataPtr, "section.rawDataPtr"),
    rawSize: parseInteger(s.rawDataSize, "section.rawDataSize"),
  };
}

export function vaToRva(vaInput: string | number, imageBaseInput: string | number) {
  const va = parseInteger(vaInput, "va");
  const imageBase = parseInteger(imageBaseInput, "image_base");
  const rva = va - imageBase;
  return { rva: rva.toString(), rva_hex: formatHex(rva), va: formatHex(va), image_base: formatHex(imageBase) };
}

export function rvaToVa(rvaInput: string | number, imageBaseInput: string | number) {
  const rva = parseInteger(rvaInput, "rva");
  const imageBase = parseInteger(imageBaseInput, "image_base");
  const va = imageBase + rva;
  return { va: va.toString(), va_hex: formatHex(va), rva: formatHex(rva), image_base: formatHex(imageBase) };
}

export function rvaToFileOffset(rvaInput: string | number, sections: Section[], strict = true, sizeOfHeadersInput?: string | number) {
  const rva = parseInteger(rvaInput, "rva");
  if (sizeOfHeadersInput !== undefined) {
    const sizeOfHeaders = parseInteger(sizeOfHeadersInput, "size_of_headers");
    if (rva >= 0n && rva < sizeOfHeaders) {
      return {
        file_offset: rva.toString(),
        file_offset_hex: formatHex(rva),
        section: "headers",
        section_delta: rva.toString(),
        section_delta_hex: formatHex(rva),
      };
    }
  }
  for (const rawSection of sections) {
    const s = normSection(rawSection);
    const mappedSize = s.vs > s.rawSize ? s.vs : s.rawSize;
    if (rva >= s.va && rva < s.va + mappedSize) {
      const delta = rva - s.va;
      if (strict && delta >= s.rawSize) throw new Error(`RVA ${formatHex(rva)} is in virtual tail of section ${s.name}, not backed by file bytes`);
      const fileOffset = s.raw + delta;
      return {
        file_offset: fileOffset.toString(),
        file_offset_hex: formatHex(fileOffset),
        section: s.name,
        section_delta: delta.toString(),
        section_delta_hex: formatHex(delta),
      };
    }
  }
  throw new Error(`RVA ${formatHex(rva)} is not inside any section`);
}

export function fileOffsetToRva(fileOffsetInput: string | number, sections: Section[], sizeOfHeadersInput?: string | number) {
  const fileOffset = parseInteger(fileOffsetInput, "file_offset");
  if (sizeOfHeadersInput !== undefined) {
    const sizeOfHeaders = parseInteger(sizeOfHeadersInput, "size_of_headers");
    if (fileOffset >= 0n && fileOffset < sizeOfHeaders) {
      return {
        rva: fileOffset.toString(),
        rva_hex: formatHex(fileOffset),
        section: "headers",
        section_delta: fileOffset.toString(),
        section_delta_hex: formatHex(fileOffset),
      };
    }
  }
  for (const rawSection of sections) {
    const s = normSection(rawSection);
    if (fileOffset >= s.raw && fileOffset < s.raw + s.rawSize) {
      const delta = fileOffset - s.raw;
      const rva = s.va + delta;
      return {
        rva: rva.toString(),
        rva_hex: formatHex(rva),
        section: s.name,
        section_delta: delta.toString(),
        section_delta_hex: formatHex(delta),
      };
    }
  }
  throw new Error(`file offset ${formatHex(fileOffset)} is not inside any section raw data`);
}

export function vaToFileOffset(va: string | number, imageBase: string | number, sections: Section[], strict = true, sizeOfHeaders?: string | number) {
  const rva = parseInteger(vaToRva(va, imageBase).rva, "rva");
  return { ...rvaToFileOffset(rva.toString(), sections, strict, sizeOfHeaders), rva: rva.toString(), rva_hex: formatHex(rva) };
}

function ensureRange(bytes: Uint8Array, off: number, len: number, what: string) {
  if (off < 0 || off + len > bytes.length) throw new Error(`PE parse failed: ${what} outside input range`);
}

function u16(bytes: Uint8Array, off: number): number {
  ensureRange(bytes, off, 2, `u16@${off}`);
  return bytes[off] | (bytes[off + 1] << 8);
}

function u32(bytes: Uint8Array, off: number): number {
  ensureRange(bytes, off, 4, `u32@${off}`);
  return (bytes[off] | (bytes[off + 1] << 8) | (bytes[off + 2] << 16) | (bytes[off + 3] << 24)) >>> 0;
}

function u64(bytes: Uint8Array, off: number): bigint {
  const lo = BigInt(u32(bytes, off));
  const hi = BigInt(u32(bytes, off + 4));
  return lo | (hi << 32n);
}

function cString(bytes: Uint8Array): string {
  const end = bytes.indexOf(0);
  return Buffer.from(end >= 0 ? bytes.slice(0, end) : bytes).toString("ascii");
}

export function peParseSections(fileHex: string) {
  const bytes = parseHexBytes(fileHex, "file");
  ensureRange(bytes, 0, 0x40, "DOS header");
  if (bytes[0] !== 0x4d || bytes[1] !== 0x5a) throw new Error("not a PE file: missing MZ header");
  const eLfanew = u32(bytes, 0x3c);
  ensureRange(bytes, eLfanew, 0x18, "PE header");
  if (bytes[eLfanew] !== 0x50 || bytes[eLfanew + 1] !== 0x45 || bytes[eLfanew + 2] !== 0 || bytes[eLfanew + 3] !== 0) {
    throw new Error("not a PE file: missing PE signature");
  }
  const coff = eLfanew + 4;
  const machine = u16(bytes, coff);
  const numberOfSections = u16(bytes, coff + 2);
  const sizeOfOptionalHeader = u16(bytes, coff + 16);
  const opt = coff + 20;
  ensureRange(bytes, opt, sizeOfOptionalHeader, "optional header");
  const magic = u16(bytes, opt);
  const isPe32Plus = magic === 0x20b;
  const isPe32 = magic === 0x10b;
  if (!isPe32 && !isPe32Plus) throw new Error(`unsupported PE optional header magic ${formatHex(BigInt(magic))}`);
  const imageBase = isPe32Plus ? u64(bytes, opt + 24) : BigInt(u32(bytes, opt + 28));
  const sectionAlignment = u32(bytes, opt + 32);
  const fileAlignment = u32(bytes, opt + 36);
  const sizeOfImage = u32(bytes, opt + 56);
  const sizeOfHeaders = u32(bytes, opt + 60);
  const sectionTable = opt + sizeOfOptionalHeader;
  ensureRange(bytes, sectionTable, numberOfSections * 40, "section table");
  const sections = [];
  for (let i = 0; i < numberOfSections; i++) {
    const off = sectionTable + i * 40;
    const nameBytes = bytes.slice(off, off + 8);
    const name = cString(nameBytes);
    const virtualSize = u32(bytes, off + 8);
    const virtualAddress = u32(bytes, off + 12);
    const rawDataSize = u32(bytes, off + 16);
    const rawDataPtr = u32(bytes, off + 20);
    const characteristics = u32(bytes, off + 36);
    sections.push({
      index: i,
      name,
      name_hex: bytesToHex(nameBytes),
      virtualAddress: formatHex(BigInt(virtualAddress)),
      virtualSize: formatHex(BigInt(virtualSize)),
      rawDataPtr: formatHex(BigInt(rawDataPtr)),
      rawDataSize: formatHex(BigInt(rawDataSize)),
      characteristics: formatHex(BigInt(characteristics), 4),
    });
  }
  return {
    machine: formatHex(BigInt(machine), 2),
    bitness: isPe32Plus ? 64 : 32,
    number_of_sections: numberOfSections,
    image_base: imageBase.toString(),
    image_base_hex: formatHex(imageBase),
    section_alignment: sectionAlignment,
    section_alignment_hex: formatHex(BigInt(sectionAlignment)),
    file_alignment: fileAlignment,
    file_alignment_hex: formatHex(BigInt(fileAlignment)),
    size_of_image: sizeOfImage,
    size_of_image_hex: formatHex(BigInt(sizeOfImage)),
    size_of_headers: sizeOfHeaders,
    size_of_headers_hex: formatHex(BigInt(sizeOfHeaders)),
    sections,
  };
}
