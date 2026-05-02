import { decodeFlags, FlagEntry } from "./bits.js";
import { formatHex, parseInteger } from "./common.js";

const pageBase: Record<string, string> = {
  "0x01": "PAGE_NOACCESS",
  "0x02": "PAGE_READONLY",
  "0x04": "PAGE_READWRITE",
  "0x08": "PAGE_WRITECOPY",
  "0x10": "PAGE_EXECUTE",
  "0x20": "PAGE_EXECUTE_READ",
  "0x40": "PAGE_EXECUTE_READWRITE",
  "0x80": "PAGE_EXECUTE_WRITECOPY",
};

const pageModifiers: FlagEntry[] = [
  { name: "PAGE_GUARD", value: "0x100" },
  { name: "PAGE_NOCACHE", value: "0x200" },
  { name: "PAGE_WRITECOMBINE", value: "0x400" },
  { name: "PAGE_TARGETS_INVALID", value: "0x40000000" },
];

export function decodePageProtection(valueInput: string | number) {
  const value = parseInteger(valueInput, "protection");
  const low = value & 0xffn;
  const base = pageBase[`0x${low.toString(16).padStart(2, "0")}`] ?? "UNKNOWN";
  const mods = decodeFlags((value & ~0xffn).toString(), pageModifiers).decoded.map((x) => x.name);
  return { value: value.toString(), value_hex: formatHex(value), base, modifiers: mods, text: [base, ...mods].join(" | ") };
}

const sectionFlags: FlagEntry[] = [
  { name: "IMAGE_SCN_TYPE_NO_PAD", value: "0x00000008" },
  { name: "IMAGE_SCN_CNT_CODE", value: "0x00000020" },
  { name: "IMAGE_SCN_CNT_INITIALIZED_DATA", value: "0x00000040" },
  { name: "IMAGE_SCN_CNT_UNINITIALIZED_DATA", value: "0x00000080" },
  { name: "IMAGE_SCN_LNK_INFO", value: "0x00000200" },
  { name: "IMAGE_SCN_LNK_REMOVE", value: "0x00000800" },
  { name: "IMAGE_SCN_LNK_COMDAT", value: "0x00001000" },
  { name: "IMAGE_SCN_GPREL", value: "0x00008000" },
  { name: "IMAGE_SCN_MEM_PURGEABLE", value: "0x00020000" },
  { name: "IMAGE_SCN_MEM_16BIT", value: "0x00020000" },
  { name: "IMAGE_SCN_MEM_LOCKED", value: "0x00040000" },
  { name: "IMAGE_SCN_MEM_PRELOAD", value: "0x00080000" },
  { name: "IMAGE_SCN_LNK_NRELOC_OVFL", value: "0x01000000" },
  { name: "IMAGE_SCN_MEM_DISCARDABLE", value: "0x02000000" },
  { name: "IMAGE_SCN_MEM_NOT_CACHED", value: "0x04000000" },
  { name: "IMAGE_SCN_MEM_NOT_PAGED", value: "0x08000000" },
  { name: "IMAGE_SCN_MEM_SHARED", value: "0x10000000" },
  { name: "IMAGE_SCN_MEM_EXECUTE", value: "0x20000000" },
  { name: "IMAGE_SCN_MEM_READ", value: "0x40000000" },
  { name: "IMAGE_SCN_MEM_WRITE", value: "0x80000000" },
];

export function decodeSectionCharacteristics(value: string | number) {
  return decodeFlags(value, sectionFlags);
}

const methods = ["METHOD_BUFFERED", "METHOD_IN_DIRECT", "METHOD_OUT_DIRECT", "METHOD_NEITHER"];
const access: Record<number, string> = {
  0: "FILE_ANY_ACCESS",
  1: "FILE_READ_ACCESS",
  2: "FILE_WRITE_ACCESS",
  3: "FILE_READ_ACCESS | FILE_WRITE_ACCESS",
};

export function decodeIoctl(codeInput: string | number) {
  const code = parseInteger(codeInput, "ioctl");
  const method = Number(code & 0x3n);
  const functionCode = Number((code >> 2n) & 0xfffn);
  const accessCode = Number((code >> 14n) & 0x3n);
  const deviceType = (code >> 16n) & 0xffffn;
  return {
    code: code.toString(),
    code_hex: formatHex(code, 4),
    device_type: deviceType.toString(),
    device_type_hex: formatHex(deviceType),
    function: functionCode,
    function_hex: formatHex(BigInt(functionCode)),
    method,
    method_name: methods[method],
    access: accessCode,
    access_name: access[accessCode],
  };
}

export function encodeIoctl(deviceTypeInput: string | number, functionInput: string | number, methodInput: string | number, accessInput: string | number) {
  const deviceType = parseInteger(deviceTypeInput, "device_type");
  const func = parseInteger(functionInput, "function");
  const method = parseInteger(methodInput, "method");
  const accessValue = parseInteger(accessInput, "access");
  if (deviceType < 0n || deviceType > 0xffffn) throw new Error("device_type must fit 16 bits");
  if (func < 0n || func > 0xfffn) throw new Error("function must fit 12 bits");
  if (method < 0n || method > 3n) throw new Error("method must fit 2 bits");
  if (accessValue < 0n || accessValue > 3n) throw new Error("access must fit 2 bits");
  const code = (deviceType << 16n) | (accessValue << 14n) | (func << 2n) | method;
  return decodeIoctl(code.toString());
}

const allocationTypeFlags: FlagEntry[] = [
  { name: "MEM_COMMIT", value: "0x00001000" },
  { name: "MEM_RESERVE", value: "0x00002000" },
  { name: "MEM_DECOMMIT", value: "0x00004000" },
  { name: "MEM_RELEASE", value: "0x00008000" },
  { name: "MEM_FREE", value: "0x00010000" },
  { name: "MEM_PRIVATE", value: "0x00020000" },
  { name: "MEM_MAPPED", value: "0x00040000" },
  { name: "MEM_RESET", value: "0x00080000" },
  { name: "MEM_TOP_DOWN", value: "0x00100000" },
  { name: "MEM_WRITE_WATCH", value: "0x00200000" },
  { name: "MEM_PHYSICAL", value: "0x00400000" },
  { name: "MEM_LARGE_PAGES", value: "0x20000000" },
];

export function decodeMemoryAllocationType(value: string | number) {
  return decodeFlags(value, allocationTypeFlags);
}

const fileAccessFlags: FlagEntry[] = [
  { name: "FILE_READ_DATA", value: "0x00000001" },
  { name: "FILE_WRITE_DATA", value: "0x00000002" },
  { name: "FILE_APPEND_DATA", value: "0x00000004" },
  { name: "FILE_READ_EA", value: "0x00000008" },
  { name: "FILE_WRITE_EA", value: "0x00000010" },
  { name: "FILE_EXECUTE", value: "0x00000020" },
  { name: "FILE_DELETE_CHILD", value: "0x00000040" },
  { name: "FILE_READ_ATTRIBUTES", value: "0x00000080" },
  { name: "FILE_WRITE_ATTRIBUTES", value: "0x00000100" },
  { name: "DELETE", value: "0x00010000" },
  { name: "READ_CONTROL", value: "0x00020000" },
  { name: "WRITE_DAC", value: "0x00040000" },
  { name: "WRITE_OWNER", value: "0x00080000" },
  { name: "SYNCHRONIZE", value: "0x00100000" },
  { name: "GENERIC_ALL", value: "0x10000000" },
  { name: "GENERIC_EXECUTE", value: "0x20000000" },
  { name: "GENERIC_WRITE", value: "0x40000000" },
  { name: "GENERIC_READ", value: "0x80000000" },
];

export function decodeFileAccess(value: string | number) {
  return decodeFlags(value, fileAccessFlags);
}

const win32Errors: Record<number, string> = {
  0: "ERROR_SUCCESS",
  2: "ERROR_FILE_NOT_FOUND",
  3: "ERROR_PATH_NOT_FOUND",
  5: "ERROR_ACCESS_DENIED",
  6: "ERROR_INVALID_HANDLE",
  8: "ERROR_NOT_ENOUGH_MEMORY",
  32: "ERROR_SHARING_VIOLATION",
  87: "ERROR_INVALID_PARAMETER",
  122: "ERROR_INSUFFICIENT_BUFFER",
  183: "ERROR_ALREADY_EXISTS",
  193: "ERROR_BAD_EXE_FORMAT",
  206: "ERROR_FILENAME_EXCED_RANGE",
  267: "ERROR_DIRECTORY",
  998: "ERROR_NOACCESS",
  1008: "ERROR_NO_TOKEN",
  1117: "ERROR_IO_DEVICE",
  1275: "ERROR_DRIVER_BLOCKED",
};

const ntstatusNames: Record<number, string> = {
  0x00000000: "STATUS_SUCCESS",
  0x00000103: "STATUS_PENDING",
  0x4000000d: "STATUS_PARTIAL_COPY",
  0x80000005: "STATUS_BUFFER_OVERFLOW",
  0x80000006: "STATUS_NO_MORE_FILES",
  0xc0000001: "STATUS_UNSUCCESSFUL",
  0xc0000005: "STATUS_ACCESS_VIOLATION",
  0xc0000008: "STATUS_INVALID_HANDLE",
  0xc000000d: "STATUS_INVALID_PARAMETER",
  0xc0000022: "STATUS_ACCESS_DENIED",
  0xc0000034: "STATUS_OBJECT_NAME_NOT_FOUND",
  0xc0000035: "STATUS_OBJECT_NAME_COLLISION",
  0xc000007b: "STATUS_INVALID_IMAGE_FORMAT",
  0xc000009a: "STATUS_INSUFFICIENT_RESOURCES",
};

const hresultNames: Record<number, string> = {
  0x00000000: "S_OK",
  0x00000001: "S_FALSE",
  0x80004001: "E_NOTIMPL",
  0x80004002: "E_NOINTERFACE",
  0x80004003: "E_POINTER",
  0x80004004: "E_ABORT",
  0x80004005: "E_FAIL",
  0x80070005: "HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)",
  0x80070057: "HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER)",
};

export function decodeWin32Error(valueInput: string | number) {
  const value = Number(parseInteger(valueInput, "win32_error"));
  return { value, value_hex: formatHex(BigInt(value)), name: win32Errors[value] ?? "UNKNOWN_WIN32_ERROR" };
}

export function decodeNtstatus(valueInput: string | number) {
  const value = Number(parseInteger(valueInput, "ntstatus") & 0xffffffffn) >>> 0;
  const severityCode = value >>> 30;
  const severity = ["Success", "Informational", "Warning", "Error"][severityCode];
  const customer = (value & 0x20000000) !== 0;
  const facility = (value >>> 16) & 0x0fff;
  const code = value & 0xffff;
  return {
    value,
    value_hex: `0x${value.toString(16).padStart(8, "0")}`,
    name: ntstatusNames[value] ?? "UNKNOWN_NTSTATUS",
    severity,
    customer,
    facility,
    facility_hex: formatHex(BigInt(facility)),
    code,
    code_hex: formatHex(BigInt(code), 2),
  };
}

export function decodeHresult(valueInput: string | number) {
  const value = Number(parseInteger(valueInput, "hresult") & 0xffffffffn) >>> 0;
  const failed = (value & 0x80000000) !== 0;
  const facility = (value >>> 16) & 0x1fff;
  const code = value & 0xffff;
  const fromWin32 = facility === 7;
  return {
    value,
    value_hex: `0x${value.toString(16).padStart(8, "0")}`,
    name: hresultNames[value] ?? "UNKNOWN_HRESULT",
    failed,
    facility,
    facility_hex: formatHex(BigInt(facility)),
    code,
    code_hex: formatHex(BigInt(code), 2),
    win32_error: fromWin32 ? decodeWin32Error(code) : undefined,
  };
}
