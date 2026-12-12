import sys
import os
import io
import json
import binascii
import base64
import re


# ############################################################################
def find_files(directory):
    file_list = list()
    for root, dirs, files in os.walk(directory):
        for item in files:
            path = os.path.join(root, item)
            file_list.append(path)
        item = None
    root = None
    dirs = None
    files = None
    file_list = sorted(file_list)
    return(file_list)


# ############################################################################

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




def parse_utf8_data(raw_bytes):
    """Parse data as UTF-8 - returns dict with results"""
    result = {}
   
    utf8_text, utf8_error = decode_utf8_safe(raw_bytes)
    if utf8_text is not None:
        result["utf8_decoded"] = utf8_text
        result["utf8_printable"] = bytes_to_printable_string(
            utf8_text.encode('utf-8', 'backslashreplace')
        )
       
        # Helper: Try to convert and parse any JSON-like string (single-quoted, unquoted keys, etc.)
        def try_parse_json(text, source="utf8"):
            if not text or not isinstance(text, str):
                return False
            
            # First: try direct json.loads (standard double-quoted JSON)
            try:
                data = json.loads(text)
                if source == "utf8":
                    result["json_data"] = data
                    result["json_valid"] = True
                    result["json_source"] = "standard_json"
                elif source == "base64":
                    result["base64_json_data"] = data
                    result["base64_json_valid"] = True
                    result["base64_json_source"] = "standard_json"
                return True
            except:
                pass

            # Second: robust conversion of single-quoted / unquoted-key JSON-like strings
            converted = convert_single_quoted_to_json(text)
            if converted is not None:
                try:
                    data = json.loads(converted)
                    if source == "utf8":
                        result["json_data"] = data
                        result["json_valid"] = True
                        result["json_source"] = "converted_from_single_quoted"
                        result["json_converted_text"] = converted  # optional debug info
                    elif source == "base64":
                        result["base64_json_data"] = data
                        result["base64_json_valid"] = True
                        result["base64_json_source"] = "converted_from_single_quoted"
                        result["base64_json_converted_text"] = converted
                    return True
                except Exception as e:
                    if source == "utf8":
                        result["json_error"] = f"conversion failed: {str(e)}"
                    elif source == "base64":
                        result["base64_json_error"] = f"conversion failed: {str(e)}"
            
            # If all fails
            if source == "utf8":
                result["json_valid"] = False
            elif source == "base64":
                result["base64_json_valid"] = False
            return False

        # === Primary: Try JSON parsing on raw UTF-8 text ===
        try_parse_json(utf8_text, source="utf8")

        # === Secondary: Only try base64 if no valid JSON was found ===
        if not result.get("json_valid", False) and is_likely_base64(utf8_text):
            base64_bytes, base64_info = decode_base64_safe(utf8_text)
            if base64_bytes is not None:
                result["base64_decoded_bytes_hex"] = base64_bytes.hex()
                result["base64_info"] = base64_info
               
                base64_utf8, _ = decode_utf8_safe(base64_bytes)
                if base64_utf8 is not None:
                    result["base64_utf8_decoded"] = base64_utf8
                   
                    # Try JSON parsing on base64-decoded text (including single-quoted)
                    try_parse_json(base64_utf8, source="base64")
   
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
            
            # Check for JSON in Huawei result (including single-quoted)
            if is_valid_json_string(huawei_utf8):
                try:
                    # Handle single-quoted JSON
                    if huawei_utf8.startswith("'") and huawei_utf8.endswith("'"):
                        temp_marker = "___SINGLE_QUOTE___"
                        json_text = huawei_utf8.replace("\\'", temp_marker)
                        json_text = json_text[1:-1]
                        json_text = json_text.replace("'", '"')
                        json_text = json_text.replace(temp_marker, '\\"')
                        result["huawei_json_data"] = json.loads(json_text)
                    else:
                        result["huawei_json_data"] = json.loads(huawei_utf8)
                    result["huawei_json_valid"] = True
                except Exception as e:
                    result["huawei_json_error"] = str(e)
    
    return result

def decode_utf8_safe(raw_bytes):
    """Try to decode as UTF-8"""
    if not raw_bytes:
        return None, "empty input"
    
    try:
        text = raw_bytes.decode("utf-8", "backslashreplace")
        return text, None
    except Exception as e:
        return None, str(e)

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


def convert_single_quoted_to_json(text):
    """
    Convert common single-quoted or unquoted-key 'JSON-like' strings into valid JSON.
    Returns the converted string if successful and valid, otherwise None.
    This is safe and conservative — only converts when it results in valid JSON.
    """
    text = text.strip()
    if len(text) < 2:
        return None

    # If it's already valid JSON, return original
    try:
        json.loads(text)
        return text
    except:
        pass

    # Only attempt conversion if it looks like an object or array
    if not ((text.startswith("{") and text.endswith("}")) or
            (text.startswith("[") and text.endswith("]")) or
            (text.startswith("'") and text.endswith("'"))):
        return None

    import re

    # Step 1: Quote unquoted keys (e.g. key: 'value' → "key": 'value')
    # Matches word characters followed by whitespace and colon
    temp = re.sub(r'\b([a-zA-Z_][a-zA-Z0-9_]*)\s*:', r'"\1":', text)

    # Step 2: Replace single quotes around keys/values with double quotes
    # This handles 'key': 'value', "key": 'value', etc.
    result = []
    i = 0
    in_string = False
    while i < len(temp):
        ch = temp[i]
        if ch == "'" and (i == 0 or temp[i-1] != '\\'):
            # Toggle string mode only if it's likely a string delimiter
            if not in_string and i > 0 and temp[i-1] in ' {:,[':
                in_string = True
            elif in_string:
                in_string = False
            result.append('"')  # replace ' with "
        elif ch == '"':
            result.append('"')  # keep double quotes
        else:
            result.append(ch)
        i += 1

    converted = ''.join(result)

    # Clean outer single quotes if present
    converted = converted.strip()
    if converted.startswith("'") and converted.endswith("'"):
        converted = converted[1:-1]

    # Final validation
    try:
        json.loads(converted)
        return converted
    except:
        return None


def is_valid_json_string(text):
    """
    Check if a string is valid JSON (double-quoted) OR can be safely converted from single-quoted pseudo-JSON.
    Returns True if json.loads() would succeed after optional conversion.
    """
    if not text:
        return False
    text = text.strip()
    if len(text) < 2:
        return False

    # First: try as-is (standard JSON)
    try:
        json.loads(text)
        return True
    except:
        pass

    # Second: try converting single-quoted / unquoted-key style
    converted = convert_single_quoted_to_json(text)
    if converted is not None:
        try:
            json.loads(converted)
            return True
        except:
            pass

    return False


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
            result["format_summary"] = "hex -> utf8 -> json"
            result["validation_result"] = {"is_valid": True, "info": "valid json object"}
            return result
        
        # If we found valid JSON in base64, stop here
        if "base64_json_data" in utf8_result and utf8_result.get("base64_json_valid", False):
            result["final_content"] = utf8_result["base64_json_data"]
            result["format_summary"] = "hex -> utf8 -> base64 -> utf8 -> json"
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
                result["format_summary"] = "hex -> huawei_base64 -> utf8 -> json"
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




# ############################################################################
"""
map_id_name = dict()
map_id_name["0x7109871a"] = "APK_SIGNATURE_SCHEME_V2_BLOCK_ID"
map_id_name["0xf05368c0"] = "APK_SIGNATURE_SCHEME_V3_BLOCK_ID"
map_id_name["0x1b93ad61"] = "APK_SIGNATURE_SCHEME_V31_BLOCK_ID"
map_id_name["0x42726577"] = "VERITY_PADDING_BLOCK_ID"
map_id_name["0x504b4453"] = "DEPENDENCY_INFO_BLOCK_ID"
map_id_name["0x2146444e"] = "GOOGLE_PLAY_FROSTING_BLOCK_ID"
map_id_name["0x2b09189e"] = "SOURCE_STAMP_V1_BLOCK_ID"
map_id_name["0x6dff800d"] = "SOURCE_STAMP_V2_BLOCK_ID"
map_id_name["0xbeeff00d"] = "STRIPPING_PROTECTION_ATTR_ID"
map_id_name["0x559f8b02"] = "ROTATION_MIN_SDK_VERSION_ATTR_ID"
map_id_name["0xc2a6b3ba"] = "ROTATION_ON_DEV_RELEASE_ATTR_ID"
map_id_name["0x3ba06f8c"] = "PROOF_OF_ROTATION_ATTR_ID"
map_id_name["0x9d6303f7"] = "PROOF_OF_ROTATION_ATTR_ID2"
map_id_name["0x7e57c0de"] = "EXTRA_BLOCK_ID"
map_id_name["0xe43c5946"] = "STAMP_TIME_ATTR_ID"
map_id_name["0xff3b5998"] = "ZERO_BLOCK"
map_id_name["0x71777777"] = "WALLE_1"
map_id_name["0x71777778"] = "WALLE_2"
map_id_name["0x71777775"] = "WALLE_3"
map_id_name["0x71777776"] = "WALLE_4"
map_id_name["0x76617364"] = "VASDOLLY_1"
map_id_name["0x881155ff"] = "VASDOLLY_2"
map_id_name["0x4d494859"] = "XIAOMI_MIHI"
map_id_name["0x71717874"] = "INTLGAME_TELEMETRY"
map_id_name["0x7a786b21"] = "Meituan_Dianping_1"
map_id_name["0x3ae21354"] = "Meituan_Dianping_2"
map_id_name["0x48415649"] = "huawei_gallery_1"
map_id_name["0x4c474249"] = "LG_LGBI"
map_id_name["0x4c474233"] = "LG_LGB3"
map_id_name["0x710987bd"] = "Tencent_QQ"
map_id_name["0x81787878"] = "Umeng_analytics"
map_id_name["0x7109871f"] = "Tencent_QiDian1"
map_id_name["0x7109871b"] = "Tencent_QiDian2"
# map_id_name["dddddddddd"] = "wwwwwwwwwwwwwwwww"
"""

google_ids = [
    "0x7109871a",
    "0xf05368c0",
    "0x1b93ad61",
    "0x42726577",
    "0x504b4453",
    "0x2146444e",
    "0x2b09189e",
    "0x6dff800d",
    "0xbeeff00d",
    "0x559f8b02",
    "0xc2a6b3ba",
    "0x3ba06f8c",
    "0x9d6303f7",
    "0x7e57c0de",
    "0xe43c5946",
    ]

# ############################################################################



infolder = "/mnt/ZFS_Z2/archive/apk_reparse_2025/"



# find all files
all_files = find_files(infolder)

# get only files with pair values
all_vals = list()
for item in all_files:
    filename = item.split("/")[-1]
    if filename.startswith("02_pairval_hex__"):
        all_vals.append(item)
item = None
all_vals = sorted(all_vals)


# PARSE EACH FILE
for logfile in all_vals:

    print("PARSING FILE --> ", logfile)

    filename = logfile.split("/")[-1]
    id_hex = filename.split("__")[-1].split(".")[0]

    if id_hex in google_ids:
        # SKIP GOOGLE PAIRS
        pass
    else:
        # PARSE NON GOOGLE
        newfile = filename.replace("02_pairval_hex", "06_pairval_dec")

        # WRITE DECODED TO NEW FILE
        with io.open(newfile, 'w') as wof:

            # read the file line by line
            with io.open(logfile, 'r', encoding="utf-8", errors="backslashreplace") as rif:
                for line in rif:
                    xline = line.strip()
                    if xline:

                        # TRY PARSING STRING
                        parsed = process_hex_line(xline)

                        #print(parsed)
                        #print(newfile)

                        # WRITE PARSED TO FILE
                        wof.write(parsed + "\n")

                        #sys.exit()

                        parsed = None
                    xline = None
                line = None
            rif = None
        wof = None
        newfile = None
    id_hex = None
    filename = None
logfile = None


sys.exit()
