#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
APK Hex Data Parser - Reliable Version
Fixed Huawei base64, proper validation, selective decoding
"""

import os
import io
import sys
import json
import binascii
import base64

# ------------------------------------------------------------
# CORE HEX FUNCTIONS
# ------------------------------------------------------------
def safe_hex_to_bytes(hex_str):
    """Convert hex string to bytes with error handling"""
    if not hex_str:
        return b"", "empty hex string"
    
    hex_str = hex_str.strip()
    
    try:
        result = binascii.unhexlify(hex_str)
        return result, None
    except binascii.Error as e:
        return b"", str(e)

def bytes_to_printable_string(raw_bytes):
    """Convert bytes to printable string with escape sequences"""
    if not raw_bytes:
        return ""
    
    result = []
    i = 0
    while i < len(raw_bytes):
        byte = raw_bytes[i]
        if 32 <= byte <= 126:
            ch = chr(byte)
            if ch == '\\':
                result.append('\\\\')
            elif ch == '"':
                result.append('\\"')
            else:
                result.append(ch)
        elif byte == 0:
            result.append('\\x00')
        elif byte == 10:
            result.append('\\n')
        elif byte == 13:
            result.append('\\r')
        elif byte == 9:
            result.append('\\t')
        else:
            result.append('\\x' + format(byte, '02x'))
        i += 1
    
    return ''.join(result)

# ------------------------------------------------------------
# ENCODING DETECTION FUNCTIONS
# ------------------------------------------------------------
def decode_utf8_safe(raw_bytes):
    """Try to decode as UTF-8"""
    if not raw_bytes:
        return None, "empty input"
    
    try:
        text = raw_bytes.decode("utf-8", "backslashreplace")
        return text, None
    except Exception as e:
        return None, str(e)

def is_valid_json_string(text):
    """Check if string is valid JSON - stricter version"""
    if not text:
        return False
    
    text = text.strip()
    if len(text) < 2:
        return False
    
    # Must start and end with proper brackets
    if not (text.startswith("{") and text.endswith("}")) and not (text.startswith("[") and text.endswith("]")):
        return False
    
    # Quick structural checks
    if text.startswith("{"):
        if text.count("{") != text.count("}"):
            return False
        if '"' not in text and "'" not in text:
            return False
    
    try:
        json.loads(text)
        return True
    except:
        return False

# ------------------------------------------------------------
# BASE64 FUNCTIONS
# ------------------------------------------------------------
def decode_base64_safe(text):
    """Try to decode as base64 - more careful"""
    if not text:
        return None, "empty input"
    
    text = text.strip()
    
    # Standard base64
    try:
        missing_padding = len(text) % 4
        if missing_padding != 0:
            text += "=" * (4 - missing_padding)
        
        result = base64.b64decode(text, validate=True)
        # Only return if decoded data is meaningful
        if len(result) > 0:
            return result, "standard base64"
    except:
        pass
    
    # URL-safe base64
    try:
        text = text.replace("-", "+").replace("_", "/")
        
        missing_padding = len(text) % 4
        if missing_padding != 0:
            text += "=" * (4 - missing_padding)
        
        result = base64.b64decode(text, validate=False)
        if len(result) > 0:
            return result, "url-safe base64"
    except Exception as e:
        return None, str(e)
    
    return None, "not base64"

def is_likely_base64(text):
    """Check if text looks like base64 - stricter"""
    if not text or len(text) < 8:  # At least 8 chars
        return False
    
    # Remove whitespace and check length
    clean_text = text.strip()
    if len(clean_text) % 4 != 0:  # Base64 should be divisible by 4
        return False
    
    base64_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
    urlsafe_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_="
    
    i = 0
    base64_count = 0
    urlsafe_count = 0
    total = 0
    
    while i < len(clean_text):
        char = clean_text[i]
        if char in base64_chars:
            base64_count += 1
        if char in urlsafe_chars:
            urlsafe_count += 1
        total += 1
        i += 1
    
    # Must be at least 90% valid base64 chars
    ratio = max(base64_count, urlsafe_count) / total if total > 0 else 0
    return ratio > 0.9

# ------------------------------------------------------------
# HUAWEI BASE64 - FIXED VERSION
# ------------------------------------------------------------
def decode_huawei_base64_fixed(raw_bytes):
    """Fixed Huawei-style base64 decoding - only for valid patterns"""
    if not raw_bytes or len(raw_bytes) < 16:
        return None, "too short or empty"
    
    # Check for Huawei patterns before attempting
    hex_str = raw_bytes.hex()
    
    # Common Huawei patterns in hex
    huawei_patterns = [
        "01000056",  # Huawei header
        "66000000",  # Another common Huawei header
    ]
    
    has_pattern = False
    for pattern in huawei_patterns:
        if hex_str.startswith(pattern):
            has_pattern = True
            break
    
    # Also check if it looks like Huawei format (4-byte aligned with specific patterns)
    if not has_pattern and len(raw_bytes) % 4 == 0:
        # Check first few bytes for binary patterns
        if raw_bytes[0] == 0x01 and raw_bytes[1] == 0x00 and raw_bytes[2] == 0x00:
            has_pattern = True
    
    if not has_pattern:
        return None, "not huawei format"
    
    # Only attempt Huawei decode if we have a pattern
    result = bytearray()
    i = 0
    
    while i < len(raw_bytes):
        chunk_size = 4
        if i + chunk_size > len(raw_bytes):
            chunk_size = len(raw_bytes) - i
        
        chunk = raw_bytes[i:i+chunk_size]
        
        # Don't modify the chunk - process as is
        try:
            decoded = base64.b64decode(chunk + b'=' * (4 - len(chunk)), validate=False)
            result.extend(decoded)
        except:
            # If decoding fails at any chunk, abort entire Huawei decode
            return None, "huawei decode failed"
        
        i += 4
    
    return bytes(result), "huawei base64"

# ------------------------------------------------------------
# VALIDATION FUNCTIONS
# ------------------------------------------------------------
def validate_decoded_data(data):
    """Check if decoded data makes sense - fixed for JSON"""
    if not data:
        return False, "empty data"
    
    # Handle dict (JSON objects)
    if isinstance(data, dict):
        return True, "valid json object"
    
    # Handle list (JSON arrays)
    if isinstance(data, list):
        return True, "valid json array"
    
    # Handle strings
    if isinstance(data, str):
        if len(data) == 0:
            return False, "empty string"
        
        printable_count = 0
        i = 0
        while i < len(data):
            char = data[i]
            code = ord(char)
            if 32 <= code <= 126 or char in '\n\r\t':
                printable_count += 1
            i += 1
        
        ratio = printable_count / len(data) if len(data) > 0 else 0
        if ratio > 0.8:  # Higher threshold for clean text
            return True, f"printable text, ratio: {ratio:.2f}"
        else:
            return False, f"mostly unprintable, ratio: {ratio:.2f}"
    
    # Handle bytes
    if isinstance(data, bytes):
        if len(data) == 0:
            return False, "empty bytes"
        
        # Check for binary patterns
        if len(data) >= 4:
            # Common binary headers
            if data[0:4] == b'\x01\x00\x00\x56':
                return True, "huawei binary header"
            if data[0:4] == b'\x66\x00\x00\x00':
                return True, "binary header 66000000"
        
        # Check for high entropy (likely binary/encrypted)
        null_count = 0
        ascii_count = 0
        i = 0
        while i < len(data):
            byte = data[i]
            if byte == 0:
                null_count += 1
            if 32 <= byte <= 126:
                ascii_count += 1
            i += 1
        
        null_ratio = null_count / len(data) if len(data) > 0 else 0
        ascii_ratio = ascii_count / len(data) if len(data) > 0 else 0
        
        if null_ratio > 0.3:
            return False, f"high null bytes: {null_ratio:.2f}"
        if ascii_ratio > 0.7:
            return True, f"mostly ascii: {ascii_ratio:.2f}"
        
        return True, "binary data"
    
    return False, "unknown data type"

# ------------------------------------------------------------
# PATTERN DETECTION
# ------------------------------------------------------------
def detect_patterns(raw_bytes):
    """Detect known patterns in raw bytes"""
    patterns = []
    
    if len(raw_bytes) >= 4:
        if raw_bytes[:4] == b'\x01\x00\x00\x56':
            patterns.append("binary_header_01000056")
        elif raw_bytes[:4] == b'\x66\x00\x00\x00':
            patterns.append("binary_header_66000000")
        
        # Check for JSON in first few bytes
        if raw_bytes[0] == 0x7b:  # '{' character
            patterns.append("possible_json")
    
    # Check for Huawei in text
    try:
        text = raw_bytes.decode('utf-8', 'ignore')
        if "huawei" in text.lower():
            patterns.append("mentions_huawei")
        if "xiaomi" in text.lower():
            patterns.append("mentions_xiaomi")
        if "packer" in text.lower():
            patterns.append("mentions_packer")
    except:
        pass
    
    return patterns

# ------------------------------------------------------------
# PARSING FUNCTIONS
# ------------------------------------------------------------
def parse_utf8_data(raw_bytes):
    """Parse data as UTF-8 - returns dict with results"""
    result = {}
    
    utf8_text, utf8_error = decode_utf8_safe(raw_bytes)
    if utf8_text is not None:
        result["utf8_decoded"] = utf8_text
        result["utf8_printable"] = bytes_to_printable_string(utf8_text.encode('utf-8', 'backslashreplace'))
        
        # Check for JSON first (highest priority)
        if is_valid_json_string(utf8_text):
            try:
                json_data = json.loads(utf8_text)
                result["json_data"] = json_data
                result["json_valid"] = True
            except Exception as e:
                result["json_error"] = str(e)
                result["json_valid"] = False
        
        # Only check for base64 if it looks like base64 AND we don't have valid JSON
        elif is_likely_base64(utf8_text):
            base64_bytes, base64_info = decode_base64_safe(utf8_text)
            if base64_bytes is not None:
                result["base64_decoded_bytes_hex"] = base64_bytes.hex()
                result["base64_info"] = base64_info
                
                # Try UTF-8 on base64 result
                base64_utf8, base64_utf8_error = decode_utf8_safe(base64_bytes)
                if base64_utf8 is not None:
                    result["base64_utf8_decoded"] = base64_utf8
                    
                    # Check for JSON in base64 result
                    if is_valid_json_string(base64_utf8):
                        try:
                            result["base64_json_data"] = json.loads(base64_utf8)
                            result["base64_json_valid"] = True
                        except Exception as e:
                            result["base64_json_error"] = str(e)
                            result["base64_json_valid"] = False
    
    return result

def should_try_huawei_base64(raw_bytes, existing_result):
    """Decide if we should try Huawei base64"""
    # Don't try if we already have valid JSON
    if "json_data" in existing_result:
        return False
    
    # Don't try if the data is very short
    if len(raw_bytes) < 16:
        return False
    
    # Check for Huawei patterns
    patterns = detect_patterns(raw_bytes)
    if "binary_header_01000056" in patterns or "mentions_huawei" in patterns:
        return True
    
    # Check hex for Huawei patterns
    hex_str = raw_bytes.hex()
    if hex_str.startswith("01000056") or hex_str.startswith("66000000"):
        return True
    
    # Check if data is 4-byte aligned and has binary characteristics
    if len(raw_bytes) % 4 == 0:
        # Check first few bytes
        if raw_bytes[0] == 0x01 and raw_bytes[1] == 0x00 and raw_bytes[2] == 0x00:
            return True
    
    return False

def parse_huawei_base64_safe(raw_bytes):
    """Safe Huawei base64 parsing - only when appropriate"""
    result = {}
    
    huawei_decoded, huawei_info = decode_huawei_base64_fixed(raw_bytes)
    if huawei_decoded is not None:
        result["huawei_base64_decoded_bytes_hex"] = huawei_decoded.hex()
        result["huawei_info"] = huawei_info
        
        # Only try UTF-8 if the decoded data looks text-like
        huawei_utf8, huawei_utf8_error = decode_utf8_safe(huawei_decoded)
        if huawei_utf8 is not None:
            result["huawei_utf8_decoded"] = huawei_utf8
            
            # Check for JSON in Huawei result
            if is_valid_json_string(huawei_utf8):
                try:
                    result["huawei_json_data"] = json.loads(huawei_utf8)
                    result["huawei_json_valid"] = True
                except Exception as e:
                    result["huawei_json_error"] = str(e)
    
    return result

# ------------------------------------------------------------
# MAIN PARSING FUNCTION
# ------------------------------------------------------------
def parse_hex_string_improved(hex_str):
    """
    Improved hex string parser with proper validation and selective decoding
    """
    
    result = {
        "input_hex": hex_str,
        "error": None,
        "decoding_steps": [],
        "final_content": None,
        "format_summary": "",
        "validation_result": None
    }
    
    # Step 1: Hex to bytes
    raw_bytes, hex_error = safe_hex_to_bytes(hex_str)
    if hex_error:
        result["error"] = hex_error
        return result
    
    result["raw_bytes_hex"] = raw_bytes.hex()
    result["raw_bytes_printable"] = bytes_to_printable_string(raw_bytes)
    result["decoding_steps"].append("hex_to_bytes")
    
    # Detect patterns
    patterns = detect_patterns(raw_bytes)
    if patterns:
        result["detected_patterns"] = patterns
    
    # Validate raw bytes
    is_valid, valid_info = validate_decoded_data(raw_bytes)
    result["raw_bytes_validation"] = {"is_valid": is_valid, "info": valid_info}
    
    # Step 2: Try UTF-8 parsing
    utf8_result = parse_utf8_data(raw_bytes)
    if utf8_result:
        result.update(utf8_result)
        result["decoding_steps"].append("utf8_parsing")
        
        # If we found valid JSON, stop here
        if "json_data" in utf8_result and utf8_result.get("json_valid", False):
            result["final_content"] = utf8_result["json_data"]
            result["format_summary"] = "hex → utf8 → json"
            result["validation_result"] = {"is_valid": True, "info": "valid json object"}
            return result
        
        # If we found valid JSON in base64, stop here
        if "base64_json_data" in utf8_result and utf8_result.get("base64_json_valid", False):
            result["final_content"] = utf8_result["base64_json_data"]
            result["format_summary"] = "hex → utf8 → base64 → utf8 → json"
            result["validation_result"] = {"is_valid": True, "info": "valid json from base64"}
            return result
    
    # Step 3: Only try Huawei base64 if it makes sense
    should_try_huawei = should_try_huawei_base64(raw_bytes, result)
    if should_try_huawei:
        huawei_result = parse_huawei_base64_safe(raw_bytes)
        if huawei_result:
            result.update(huawei_result)
            result["decoding_steps"].append("huawei_base64_parsing")
            
            if "huawei_json_data" in huawei_result and huawei_result.get("huawei_json_valid", False):
                result["final_content"] = huawei_result["huawei_json_data"]
                result["format_summary"] = "hex → huawei_base64 → utf8 → json"
                result["validation_result"] = {"is_valid": True, "info": "valid json from huawei base64"}
                return result
    
    # Step 4: Determine final content
    if "json_data" in result:
        result["final_content"] = result["json_data"]
        result["format_summary"] = "json"
    elif "base64_json_data" in result:
        result["final_content"] = result["base64_json_data"]
        result["format_summary"] = "json_from_base64"
    elif "huawei_json_data" in result:
        result["final_content"] = result["huawei_json_data"]
        result["format_summary"] = "json_from_huawei"
    elif "utf8_decoded" in result:
        result["final_content"] = result["utf8_decoded"]
        result["format_summary"] = "utf8_text"
    else:
        result["final_content"] = result["raw_bytes_printable"]
        result["format_summary"] = "binary"
    
    # Final validation
    is_valid, valid_info = validate_decoded_data(result["final_content"])
    result["validation_result"] = {"is_valid": is_valid, "info": valid_info}
    
    return result

# ------------------------------------------------------------
# FILE PROCESSING FUNCTIONS
# ------------------------------------------------------------
def process_hex_line(line):
    """Process a single hex line and return JSON string"""
    result = parse_hex_string_improved(line)
    
    def default_serializer(obj):
        if isinstance(obj, bytes):
            return obj.hex()
        raise TypeError(f"Type {type(obj)} not serializable")
    
    try:
        json_str = json.dumps(result, default=default_serializer, ensure_ascii=False)
        return json_str
    except Exception as e:
        error_result = {
            "input_hex": line[:100] + "..." if len(line) > 100 else line,
            "error": f"JSON serialization failed: {str(e)}",
            "decoding_steps": [],
            "final_content": None,
            "format_summary": "error"
        }
        return json.dumps(error_result, ensure_ascii=False)

def process_file(input_file, output_file=None):
    """Process a file of hex strings, write JSON lines"""
    if not os.path.exists(input_file):
        print(f"Error: File not found: {input_file}", file=sys.stderr)
        return None
    
    # Generate output filename with __parsed suffix
    if output_file is None:
        base_name = os.path.basename(input_file)
        name_no_ext = os.path.splitext(base_name)[0]
        output_file = name_no_ext + "__parsed.txt"
    
    line_count = 0
    success_count = 0
    error_count = 0
    
    try:
        input_f = io.open(input_file, "r", encoding="utf-8")
        output_f = io.open(output_file, "w", encoding="utf-8")
        
        while True:
            line = input_f.readline()
            if not line:
                break
            
            line = line.strip()
            if not line:
                continue
            
            line_count += 1
            
            # Progress indicator
            #if line_count % 100 == 0:
            #    print(f"Processing line {line_count}...", file=sys.stderr)
            
            try:
                json_line = process_hex_line(line)
                output_f.write(json_line + "\n")
                success_count += 1
            except Exception as e:
                error_result = {
                    "input_hex": line[:100] + "..." if len(line) > 100 else line,
                    "error": str(e),
                    "decoding_steps": [],
                    "final_content": None,
                    "format_summary": "error"
                }
                output_f.write(json.dumps(error_result, ensure_ascii=False) + "\n")
                error_count += 1
        
        input_f.close()
        output_f.close()
        
        print(f"Processed {line_count} lines", file=sys.stderr)
        print(f"Success: {success_count}, Errors: {error_count}", file=sys.stderr)
        print(f"Results saved to: {output_file}", file=sys.stderr)
        
        return output_file, line_count
        
    except Exception as e:
        print(f"Error processing file: {str(e)}", file=sys.stderr)
        return None

# ------------------------------------------------------------
# COMMAND LINE INTERFACE
# ------------------------------------------------------------
def main():
    if len(sys.argv) < 2:
        print("Usage: python 07_hex_guess_v2.py <input_file.txt> [output_file.txt]")
        print("       python 07_hex_guess_v2.py <hex_string>")
        print("")
        print("Examples:")
        print("  python 07_hex_guess_v2.py data.txt")
        print("  python 07_hex_guess_v2.py data.txt results__parsed.txt")
        print("  python 07_hex_guess_v2.py 7b226368616e6e656c223a22687561776569227d")
        return
    
    input_arg = sys.argv[1]
    
    # If it's a hex string (not a file), parse it directly
    is_file = os.path.exists(input_arg)
    is_long_string = len(input_arg) > 256
    
    if not is_file and not is_long_string:
        try:
            result = process_hex_line(input_arg)
            print(result)
        except Exception as e:
            print(f"Error: {str(e)}")
        return
    
    # Otherwise, process as file
    output_file = sys.argv[2] if len(sys.argv) > 2 else None
    process_file(input_arg, output_file)

if __name__ == "__main__":
    main()
