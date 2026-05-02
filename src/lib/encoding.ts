import { Buffer } from "node:buffer";
import { bytesToHex, parseHexBytes } from "./common.js";

export type DataFormat = "text" | "hex" | "base64";
export type TextEncoding = "utf8" | "utf16le" | "latin1" | "ascii";

function decodeInput(input: string, format: DataFormat, textEncoding: TextEncoding = "utf8"): Buffer {
  switch (format) {
    case "hex":
      return Buffer.from(parseHexBytes(input));
    case "base64":
      return Buffer.from(input, "base64");
    case "text":
      return Buffer.from(input, textEncoding);
    default:
      throw new Error("input_format must be one of: text, hex, base64");
  }
}

function encodeOutput(buf: Buffer, outputFormat: DataFormat, textEncoding: TextEncoding = "utf8"): string {
  switch (outputFormat) {
    case "hex":
      return buf.toString("hex");
    case "base64":
      return buf.toString("base64");
    case "text":
      return buf.toString(textEncoding);
    default:
      throw new Error("output_format must be one of: text, hex, base64");
  }
}

export function convert(input: string, inputFormat: DataFormat, outputFormat: DataFormat, textEncoding: TextEncoding = "utf8") {
  const buf = decodeInput(input, inputFormat, textEncoding);
  return {
    input_format: inputFormat,
    output_format: outputFormat,
    text_encoding: textEncoding,
    length: buf.length,
    output: encodeOutput(buf, outputFormat, textEncoding),
    hex: buf.toString("hex"),
    base64: buf.toString("base64"),
  };
}

export function hexEncode(input: string, inputFormat: DataFormat = "text", textEncoding: TextEncoding = "utf8") {
  return convert(input, inputFormat, "hex", textEncoding);
}

export function hexDecode(hex: string, outputFormat: DataFormat = "text", textEncoding: TextEncoding = "utf8") {
  return convert(hex, "hex", outputFormat, textEncoding);
}

export function base64Encode(input: string, inputFormat: DataFormat = "text", textEncoding: TextEncoding = "utf8") {
  return convert(input, inputFormat, "base64", textEncoding);
}

export function base64Decode(base64: string, outputFormat: DataFormat = "text", textEncoding: TextEncoding = "utf8") {
  return convert(base64, "base64", outputFormat, textEncoding);
}

export function urlEncode(text: string) {
  return { encoded: encodeURIComponent(text) };
}

export function urlDecode(text: string) {
  return { decoded: decodeURIComponent(text) };
}

export function utf16leDecode(hex: string) {
  const bytes = parseHexBytes(hex);
  return { text: Buffer.from(bytes).toString("utf16le") };
}

export function xorWithKey(dataHex: string, keyHex: string) {
  const data = parseHexBytes(dataHex, "data");
  const key = parseHexBytes(keyHex, "key");
  if (key.length === 0) throw new Error("key must not be empty");
  const out = data.map((b, i) => b ^ key[i % key.length]);
  return { hex: bytesToHex(out), hex_compact: bytesToHex(out, false), latin1: Buffer.from(out).toString("latin1") };
}

function scoreEnglish(bytes: Uint8Array): number {
  let score = 0;
  for (const b of bytes) {
    if (b === 0x20) score += 2;
    else if ((b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a)) score += 1.5;
    else if (b >= 0x30 && b <= 0x39) score += 0.8;
    else if ([0x2e, 0x2c, 0x3a, 0x3b, 0x21, 0x3f, 0x27, 0x22, 0x2d, 0x5f, 0x2f, 0x5c].includes(b)) score += 0.4;
    else if (b >= 0x20 && b <= 0x7e) score += 0.1;
    else score -= 4;
  }
  return score;
}

export function xorSingleByteBruteforce(dataHex: string, top = 10) {
  const data = parseHexBytes(dataHex, "data");
  const candidates = [];
  for (let k = 0; k <= 0xff; k++) {
    const out = data.map((b) => b ^ k);
    candidates.push({
      key: k,
      key_hex: k.toString(16).padStart(2, "0"),
      score: scoreEnglish(out),
      text: Buffer.from(out).toString("latin1"),
      hex: bytesToHex(out, false),
    });
  }
  candidates.sort((a, b) => b.score - a.score);
  return { candidates: candidates.slice(0, top) };
}
