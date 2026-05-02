import { Buffer } from "node:buffer";
import { alignUp } from "./align.js";
import { bytesToHex, formatHex, parseHexBytes, parseInteger, toSignedN, toUnsignedN } from "./common.js";

const alphabetSets = [
  "abcdefghijklmnopqrstuvwxyz",
  "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  "0123456789",
];

export function cyclicCreate(length: number, alphabet = alphabetSets.join("")) {
  if (!Number.isInteger(length) || length < 0) throw new Error("length must be a non-negative integer");
  const parts: number[] = [];
  outer: for (const a of alphabetSets[0]) {
    for (const b of alphabetSets[1]) {
      for (const c of alphabetSets[2]) {
        for (const ch of [a, b, c]) {
          parts.push(ch.charCodeAt(0));
          if (parts.length >= length) break outer;
        }
      }
    }
  }
  const bytes = Uint8Array.from(parts);
  return { length, ascii: Buffer.from(bytes).toString("latin1"), hex: bytesToHex(bytes), note: `alphabet parameter reserved; current pattern is Metasploit-style triplets` };
}

function deBruijnSequence(alphabet: string, n: number): string {
  const k = alphabet.length;
  const a = new Array<number>(k * n).fill(0);
  const sequence: string[] = [];
  function db(t: number, p: number) {
    if (t > n) {
      if (n % p === 0) for (let j = 1; j <= p; j++) sequence.push(alphabet[a[j]]);
    } else {
      a[t] = a[t - p];
      db(t + 1, p);
      for (let j = a[t - p] + 1; j < k; j++) {
        a[t] = j;
        db(t + 1, t);
      }
    }
  }
  db(1, 1);
  return sequence.join("");
}

export function cyclicCreateDeBruijn(length: number, alphabet = "abcdefghijklmnopqrstuvwxyz", n = 4) {
  if (!Number.isInteger(length) || length < 0) throw new Error("length must be a non-negative integer");
  if (!Number.isInteger(n) || n <= 0) throw new Error("n must be a positive integer");
  if (alphabet.length < 2) throw new Error("alphabet must contain at least 2 characters");
  const seq = deBruijnSequence(alphabet, n);
  const repeated = seq.repeat(Math.ceil(length / seq.length) + 1).slice(0, length);
  return { length, alphabet, n, ascii: repeated, hex: Buffer.from(repeated, "latin1").toString("hex") };
}

export function cyclicFindDeBruijn(needleInput: string, maxLength = 8192, alphabet = "abcdefghijklmnopqrstuvwxyz", n = 4, endian: "little" | "big" = "little") {
  const pattern = cyclicCreateDeBruijn(maxLength, alphabet, n).ascii;
  const needles = new Set<string>([needleInput]);
  try {
    const bytes = parseHexBytes(needleInput, "needle");
    needles.add(Buffer.from(bytes).toString("latin1"));
    if (bytes.length > 1) needles.add(Buffer.from(endian === "little" ? [...bytes].reverse() : bytes).toString("latin1"));
  } catch {
    // raw search only
  }
  for (const nstr of needles) {
    const offset = pattern.indexOf(nstr);
    if (offset >= 0) return { found: true, offset, needle: nstr, max_length: maxLength };
  }
  return { found: false, offset: -1, max_length: maxLength };
}

export function cyclicFind(needleInput: string, maxLength = 8192, endian: "little" | "big" = "little") {
  const pattern = cyclicCreate(maxLength).ascii;
  const needles = new Set<string>();
  needles.add(needleInput);
  try {
    const bytes = parseHexBytes(needleInput, "needle");
    needles.add(Buffer.from(bytes).toString("latin1"));
    needles.add(Buffer.from(endian === "little" ? [...bytes].reverse() : bytes).toString("latin1"));
  } catch {
    // If it is not hex, keep raw ASCII search only.
  }
  for (const n of needles) {
    const offset = pattern.indexOf(n);
    if (offset >= 0) return { found: true, offset, needle: n, max_length: maxLength };
  }
  return { found: false, offset: -1, max_length: maxLength };
}

export function calcBase(leakAddrInput: string | number, symbolOffsetInput: string | number) {
  const leak = parseInteger(leakAddrInput, "leak_addr");
  const off = parseInteger(symbolOffsetInput, "symbol_offset");
  const base = leak - off;
  return { base: base.toString(), base_hex: formatHex(base), leak_addr_hex: formatHex(leak), symbol_offset_hex: formatHex(off) };
}

export function calcSymbolAddr(baseInput: string | number, symbolOffsetInput: string | number) {
  const base = parseInteger(baseInput, "base");
  const off = parseInteger(symbolOffsetInput, "symbol_offset");
  const addr = base + off;
  return { address: addr.toString(), address_hex: formatHex(addr), base_hex: formatHex(base), symbol_offset_hex: formatHex(off) };
}

export function badcharCheck(payloadHex: string, badcharsHex = "00 0a 0d") {
  const payload = parseHexBytes(payloadHex, "payload");
  const badchars = parseHexBytes(badcharsHex, "badchars");
  const bad = new Set([...badchars]);
  const hits = [...payload]
    .map((b, i) => ({ offset: i, byte: b }))
    .filter((x) => bad.has(x.byte))
    .map((x) => ({ offset: x.offset, byte_hex: x.byte.toString(16).padStart(2, "0") }));
  return { ok: hits.length === 0, hits, payload_length: payload.length };
}

export function safeLinkingEncode(ptrInput: string | number, posInput: string | number) {
  const ptr = parseInteger(ptrInput, "ptr");
  const pos = parseInteger(posInput, "pos");
  const encoded = ptr ^ (pos >> 12n);
  return { encoded: encoded.toString(), encoded_hex: formatHex(encoded), ptr_hex: formatHex(ptr), pos_hex: formatHex(pos) };
}

export function safeLinkingDecode(encodedInput: string | number, posInput: string | number) {
  const encoded = parseInteger(encodedInput, "encoded");
  const pos = parseInteger(posInput, "pos");
  const ptr = encoded ^ (pos >> 12n);
  return { ptr: ptr.toString(), ptr_hex: formatHex(ptr), encoded_hex: formatHex(encoded), pos_hex: formatHex(pos) };
}

function packUnsignedLe(valueInput: string | number, bits: 32 | 64) {
  const value = toUnsignedN(parseInteger(valueInput, "value"), bits);
  const bytes = [];
  for (let i = 0; i < bits / 8; i++) bytes.push(Number((value >> BigInt(i * 8)) & 0xffn));
  return { value: value.toString(), value_hex: formatHex(value, bits / 8), bytes_hex: bytesToHex(Uint8Array.from(bytes)), bytes_hex_compact: bytesToHex(Uint8Array.from(bytes), false) };
}

function unpackUnsignedLe(bytesInput: string, bits: 32 | 64, signed = false) {
  const bytes = parseHexBytes(bytesInput, "bytes");
  if (bytes.length !== bits / 8) throw new Error(`expected exactly ${bits / 8} bytes`);
  let value = 0n;
  for (let i = 0; i < bytes.length; i++) value |= BigInt(bytes[i]) << BigInt(i * 8);
  const signedValue = toSignedN(value, bits);
  return {
    unsigned: value.toString(),
    unsigned_hex: formatHex(value, bits / 8),
    signed: signedValue.toString(),
    selected: signed ? signedValue.toString() : value.toString(),
    selected_hex: signed ? formatHex(signedValue) : formatHex(value, bits / 8),
  };
}

export function p32(value: string | number) { return packUnsignedLe(value, 32); }
export function p64(value: string | number) { return packUnsignedLe(value, 64); }
export function u32(bytes: string, signed = false) { return unpackUnsignedLe(bytes, 32, signed); }
export function u64(bytes: string, signed = false) { return unpackUnsignedLe(bytes, 64, signed); }

export function glibcChunkSize(requestInput: string | number, ptrSize: 4 | 8 = 8) {
  const request = parseInteger(requestInput, "request");
  const sizeSz = BigInt(ptrSize);
  const mallocAlignment = BigInt(ptrSize * 2);
  const minSize = ptrSize === 8 ? 0x20n : 0x10n;
  const raw = request + sizeSz;
  const aligned = parseInteger(alignUp(raw.toString(), mallocAlignment.toString()).result);
  const chunkSize = aligned < minSize ? minSize : aligned;
  return {
    request: request.toString(),
    request_hex: formatHex(request),
    ptr_size: ptrSize,
    malloc_alignment: mallocAlignment.toString(),
    min_size: minSize.toString(),
    chunk_size: chunkSize.toString(),
    chunk_size_hex: formatHex(chunkSize),
  };
}

export function glibcTcacheIndex(sizeInput: string | number, inputKind: "request" | "chunk" = "request", ptrSize: 4 | 8 = 8) {
  const chunkSize = inputKind === "request"
    ? parseInteger(glibcChunkSize(sizeInput, ptrSize).chunk_size)
    : parseInteger(sizeInput, "chunk_size");
  const minSize = ptrSize === 8 ? 0x20n : 0x10n;
  const alignment = BigInt(ptrSize * 2);
  if (chunkSize < minSize || (chunkSize % alignment) !== 0n) throw new Error("chunk size is below MINSIZE or not aligned");
  const index = (chunkSize - minSize) / alignment;
  return {
    input_kind: inputKind,
    ptr_size: ptrSize,
    chunk_size: chunkSize.toString(),
    chunk_size_hex: formatHex(chunkSize),
    tcache_index: index.toString(),
    tcache_index_hex: formatHex(index),
  };
}

export function oneGadgetConstraintHelper(constraints: string[], knownFacts: string[] = []) {
  const facts = knownFacts.map((x) => x.toLowerCase());
  const analyzed = constraints.map((constraint) => {
    const c = constraint.toLowerCase();
    const satisfied = facts.some((f) => f.includes(c) || c.includes(f));
    let hint = "manual verification required";
    if (/(rax|rbx|rcx|rdx|rsi|rdi|rsp|rbp|r\d+).*== null|null.*(rax|rbx|rcx|rdx|rsi|rdi|rsp|rbp|r\d+)/.test(c)) {
      hint = "ensure the mentioned register or stack slot is zero before jumping to the one_gadget";
    } else if (/writable/.test(c)) {
      hint = "ensure the referenced memory address is mapped writable";
    } else if (/rsp\+/.test(c) || /\[rsp/.test(c)) {
      hint = "inspect stack layout at gadget entry; stack slots often need NULL or valid argv/envp pointers";
    }
    return { constraint, satisfied_by_known_facts: satisfied, hint };
  });
  return {
    all_known_satisfied: analyzed.every((x) => x.satisfied_by_known_facts),
    constraints: analyzed,
    note: "This is a checklist helper, not a symbolic executor; validate constraints in debugger/emulator.",
  };
}
