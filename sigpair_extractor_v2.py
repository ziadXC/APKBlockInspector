#!/usr/bin/env python3

import sys
import os
import struct
import binascii
import json
import io

# ===========================
# GLOBAL DEBUG FLAG
# ===========================
DEBUG = False

def set_debug(enabled):
    global DEBUG
    if isinstance(enabled, bool):
        DEBUG = enabled

def debug(msg):
    if DEBUG and isinstance(msg, str):
        print(f"[DEBUG] {msg}", file=sys.stderr)

# ===========================
# VALIDATION HELPERS
# ===========================
def validate_file(path):
    valid = False
    try:
        if isinstance(path, str) and os.path.isfile(path):
            size = os.path.getsize(path)
            if size >= 100:
                valid = True
    except Exception:
        valid = False
    return valid

def validate_bytes(data):
    return isinstance(data, (bytes, bytearray)) and len(data) > 0

def check_range(data_size, offset, length):
    return isinstance(data_size, int) and data_size > 0 and \
           isinstance(offset, int) and offset >= 0 and \
           isinstance(length, int) and length >= 0 and \
           offset + length <= data_size

# ===========================
# BINARY READ HELPERS
# ===========================
def read_u32_le(buf, offset):
    val = 0
    try:
        if validate_bytes(buf) and check_range(len(buf), offset, 4):
            val = struct.unpack_from("<I", buf, offset)[0]
    except Exception:
        val = 0
    return val

def read_u64_le(buf, offset):
    val = 0
    try:
        if validate_bytes(buf) and check_range(len(buf), offset, 8):
            val = struct.unpack_from("<Q", buf, offset)[0]
    except Exception:
        val = 0
    return val

def read_bytes(buf, offset, length):
    val = b""
    try:
        if validate_bytes(buf) and check_range(len(buf), offset, length):
            val = buf[offset:offset+length]
    except Exception:
        val = b""
    return val

def bytes_to_hex(data):
    s = ""
    try:
        if validate_bytes(data):
            s = binascii.hexlify(data).decode("ascii")
    except Exception:
        s = ""
    return s

# ===========================
# ZIP/APK EOCD LOCATORS
# ===========================
def find_eocd(data):
    offset = -1
    try:
        if validate_bytes(data):
            size = len(data)
            sig = b"PK\x05\x06"
            min_size = 22
            if size >= min_size:
                max_search = min(65536, size)
                start = max(0, size - max_search)
                for i in range(size - min_size, start - 1, -1):
                    if data[i:i+4] == sig:
                        offset = i
                        break
    except Exception:
        offset = -1
    return offset

def get_cd_offset(data, eocd_offset):
    offset = -1
    try:
        if validate_bytes(data) and check_range(len(data), eocd_offset, 22):
            offset = read_u32_le(data, eocd_offset + 16)
    except Exception:
        offset = -1
    return offset

# ===========================
# APK SIGNATURE BLOCK LOCATOR
# ===========================
def find_apk_block(data):
    info = {
        "valid": False,
        "block_start": -1,
        "block_size": 0,
        "header_size": 0,
        "footer_size": 0,
        "size_match": False,
        "errors": []
    }
    try:
        if not validate_bytes(data):
            info["errors"].append("Invalid data")
            return info
        eocd = find_eocd(data)
        if eocd < 0:
            info["errors"].append("EOCD not found")
            return info
        cd_offset = get_cd_offset(data, eocd)
        if cd_offset <= 0 or cd_offset >= len(data):
            info["errors"].append("CD offset invalid")
            return info
        # Magic is always 16 bytes at the **end of block** before CD
        footer_magic_offset = cd_offset - 16
        magic = read_bytes(data, footer_magic_offset, 16)
        if magic != b"APK Sig Block 42":
            info["errors"].append("APK signature magic not found")
            return info
        # Footer: previous 8 bytes contain block size (excluding these 8 bytes)
        footer_size_offset = footer_magic_offset - 8
        block_size = read_u64_le(data, footer_size_offset)
        if block_size == 0 or block_size > cd_offset:
            info["errors"].append("Invalid block size")
            return info
        block_start = cd_offset - block_size - 8
        if block_start < 0:
            info["errors"].append("Block start negative")
            return info
        header_size = read_u64_le(data, block_start)
        footer_size = block_size
        info.update({
            "valid": True,
            "block_start": block_start,
            "block_size": block_size + 8,  # include footer
            "header_size": header_size,
            "footer_size": footer_size,
            "size_match": (header_size == footer_size)
        })
    except Exception as e:
        info["errors"].append(str(e))
    return info

# ===========================
# APK SIGNATURE PAIR PARSER
# ===========================

APK_BLOCK_IDS = {
    0x7109871a: "APK_SIGNATURE_SCHEME_V2_BLOCK_ID",
    0xf05368c0: "APK_SIGNATURE_SCHEME_V3_BLOCK_ID",
    0x1b93ad61: "APK_SIGNATURE_SCHEME_V31_BLOCK_ID",
    0x504b4453: "DEPENDENCY_INFO_BLOCK_ID",
    0x42726577: "VERITY_PADDING_BLOCK_ID",
    0x6dff800d: "V2_SOURCE_STAMP_BLOCK_ID",
    0x2b09189e: "V1_SOURCE_STAMP_BLOCK_ID",
    0x3ba06f8c: "PROOF_OF_ROTATION_ATTR_ID",
    0x9d6303f7: "PROOF_OF_ROTATION_ATTR_ID",
    0x559f8b02: "ROTATION_MIN_SDK_VERSION_ATTR_ID",
    0xc2a6b3ba: "ROTATION_ON_DEV_RELEASE_ATTR_ID",
    0xe43c5946: "STAMP_TIME_ATTR_ID",
    0xbeeff00d: "STRIPPING_PROTECTION_ATTR_ID",
    0x7e57c0de: "EXTRA_BLOCK_ID",
    0x4e341c0b: "Chinese mobile",
    0x71536966: "LANDI",
    0xff3b5998: "Meta",
    0x2bcd4214: "Huawei HMS Core",
    0x7a786b21: "Packer Ng Signature Scheme v2 (Meituan Dianping)",
    0x71777777: "Walle",
    0x881155ff: "VasDolly",
    0x71717874: "INTLGAME Telemetry",
    0x4c474233: "LGEMC",
    0x4c474249: "LGEMC"




}

def get_block_name(block_id):
    name = "UNKNOWN"
    try:
        if isinstance(block_id, int):
            name = APK_BLOCK_IDS.get(block_id, f"UNKNOWN_0x{block_id:08x}")
    except Exception:
        name = "UNKNOWN"
    return name

def format_pairs_with_names(pairs):
    formatted_pairs = []
    for pair in pairs:
        pair_id = pair.get("id", 0)
        pair_hex = f"0x{pair_id:08x}"
        pair_name = get_block_name(pair_id)
        formatted_pair = pair.copy()
        formatted_pair["id_hex"] = pair_hex
        formatted_pair["name"] = pair_name
        formatted_pairs.append(formatted_pair)
    return formatted_pairs


def parse_pairs(data, block_info):
    pairs = []
    try:
        if not block_info["valid"]:
            return pairs
        start = block_info["block_start"] + 8
        end = block_info["block_start"] + block_info["block_size"] - 24  # exclude footer
        pos = start
        size = len(data)
        while pos + 8 <= end:
            length = read_u64_le(data, pos)
            if length < 4 or not check_range(size, pos + 8, length):
                break
            pair_id = read_u32_le(data, pos + 8)
            payload_start = pos + 12
            payload_size = length - 4
            if payload_size < 0 or not check_range(size, payload_start, payload_size):
                break
            payload_data = read_bytes(data, payload_start, payload_size)
            pairs.append({
                "valid": True,
                "id": pair_id,
                "length": length,
                "payload_size": payload_size,
                "payload_hex": bytes_to_hex(payload_data)
            })
            pos += 8 + length
    except Exception:
        pass
    return pairs

# ===========================
# MAIN EXTRACTOR FUNCTION
# ===========================
def extract_apk_signature(file_path, debug_mode=False):
    set_debug(debug_mode)
    result = {
        "success": False,
        "errors": [],
        "file_size": 0,
        "signing_block": {},
    }
    if not validate_file(file_path):
        result["errors"].append("Invalid or unreadable file")
        return result
    try:
        with io.open(file_path, "rb") as f:
            data = f.read()
        result["file_size"] = len(data)
        block_info = find_apk_block(data)
        result["signing_block"] = block_info
        if block_info["valid"]:
            block_data = read_bytes(data, block_info["block_start"], block_info["block_size"])
            result["signing_block"]["full_block_hex"] = bytes_to_hex(block_data)
            pairs = parse_pairs(data, block_info)
            pairs = format_pairs_with_names(pairs)
            result["signing_block"]["pairs"] = pairs
            result["signing_block"]["pair_count"] = len(pairs)
        result["success"] = True
    except Exception as e:
        result["errors"].append(str(e))
    return result

# ===========================
# CLI
# ===========================
def main():
    if len(sys.argv) < 2:
        print("Usage: python3 apk_extractor.py <apk_file> [debug]")
        sys.exit(1)
    path = sys.argv[1]
    debug_flag = len(sys.argv) > 2 and sys.argv[2].lower() == "true"
    output = extract_apk_signature(path, debug_flag)
    print(json.dumps(output, indent=2))

if __name__ == "__main__":
    main()
