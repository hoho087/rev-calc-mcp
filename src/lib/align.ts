import { formatHex, parseInteger } from "./common.js";

function assertAlignment(alignment: bigint) {
  if (alignment <= 0n) throw new Error("alignment/page_size must be > 0");
}

export function alignDown(valueInput: string | number, alignmentInput: string | number) {
  const value = parseInteger(valueInput, "value");
  const alignment = parseInteger(alignmentInput, "alignment");
  assertAlignment(alignment);
  const result = value - (((value % alignment) + alignment) % alignment);
  return { value: value.toString(), alignment: alignment.toString(), result: result.toString(), result_hex: formatHex(result) };
}

export function alignUp(valueInput: string | number, alignmentInput: string | number) {
  const value = parseInteger(valueInput, "value");
  const alignment = parseInteger(alignmentInput, "alignment");
  assertAlignment(alignment);
  const remainder = ((value % alignment) + alignment) % alignment;
  const result = remainder === 0n ? value : value + alignment - remainder;
  return { value: value.toString(), alignment: alignment.toString(), result: result.toString(), result_hex: formatHex(result) };
}

export function pageBase(address: string | number, pageSize: string | number = "0x1000") {
  return alignDown(address, pageSize);
}

export function pageOffset(addressInput: string | number, pageSizeInput: string | number = "0x1000") {
  const address = parseInteger(addressInput, "address");
  const pageSize = parseInteger(pageSizeInput, "page_size");
  assertAlignment(pageSize);
  const result = ((address % pageSize) + pageSize) % pageSize;
  return { address: address.toString(), page_size: pageSize.toString(), offset: result.toString(), offset_hex: formatHex(result) };
}
