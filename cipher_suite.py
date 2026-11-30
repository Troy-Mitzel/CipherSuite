from __future__ import annotations

import base64
import binascii
import codecs
import datetime as dt
import gzip
import hashlib
import html
import ipaddress
import json
import math
import quopri
import re
import socket
import struct
import time
import urllib.parse
import zlib
from collections import Counter
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog

import customtkinter as ctk

APP_NAME = "Cipher Suite"
APP_VERSION = "3.0"
MAX_FILE_SIZE = 50 * 1024 * 1024
DATA_DIR = Path.home() / ".cipher_suite"
DATA_DIR.mkdir(parents=True, exist_ok=True)
HISTORY_FILE = DATA_DIR / "history.json"
RECIPES_FILE = DATA_DIR / "recipes.json"

# ---------- Encoding helpers ----------
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
MORSE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E",
    "..-.": "F", "--.": "G", "....": "H", "..": "I", ".---": "J",
    "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O",
    ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T",
    "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y",
    "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
    "...--": "3", "....-": "4", ".....": "5", "-....": "6",
    "--...": "7", "---..": "8", "----.": "9", ".-.-.-": ".",
    "--..--": ",", "..--..": "?", "-.-.--": "!", "-..-.": "/",
    "-.--.": "(", "-.--.-": ")", ".-...": "&", "---...": ":",
    "-.-.-.": ";", "-...-": "=", ".-.-.": "+", "-....-": "-",
    "..--.-": "_", ".-..-.": '"', "...-..-": "$", ".--.-.": "@",
}
MORSE_ENCODE = {v: k for k, v in MORSE.items()}
FORMATS = [
    "Text", "Hex", "Binary", "Base64", "Base32", "Base58", "Base85",
    "URL", "HTML Entities", "Unicode Escapes", "Decimal Bytes", "Octal Bytes",
    "Morse", "Quoted-Printable", "ROT13", "ROT47",
]


def b58decode(text: str) -> bytes:
    text = text.strip()
    if not text:
        return b""
    number = 0
    for char in text:
        if char not in B58_ALPHABET:
            raise ValueError(f"Invalid Base58 character: {char!r}")
        number = number * 58 + B58_ALPHABET.index(char)
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\x00" * (len(text) - len(text.lstrip("1"))) + raw


def b58encode(data: bytes) -> str:
    zeros = len(data) - len(data.lstrip(b"\x00"))
    number = int.from_bytes(data, "big")
    out = ""
    while number:
        number, rem = divmod(number, 58)
        out = B58_ALPHABET[rem] + out
    return "1" * zeros + out


def rot47(text: str) -> str:
    return "".join(chr(33 + ((ord(c) - 33 + 47) % 94)) if 33 <= ord(c) <= 126 else c for c in text)


def input_to_bytes(text: str, fmt: str) -> bytes:
    if fmt == "Text":
        return text.encode("utf-8")
    if fmt == "Hex":
        cleaned = re.sub(r"(?:0x|\\x|\s|,|:|-)", "", text, flags=re.I)
        if len(cleaned) % 2:
            raise ValueError("Hex input must contain an even number of digits.")
        return bytes.fromhex(cleaned)
    if fmt == "Binary":
        cleaned = re.sub(r"[\s,_]", "", text)
        if not re.fullmatch(r"[01]*", cleaned) or len(cleaned) % 8:
            raise ValueError("Binary input must contain groups of 8 bits (0s and 1s).")
        return bytes(int(cleaned[i:i+8], 2) for i in range(0, len(cleaned), 8))
    if fmt == "Base64":
        return base64.b64decode(text.strip(), validate=True)
    if fmt == "Base32":
        return base64.b32decode(text.strip().upper())
    if fmt == "Base58":
        return b58decode(text)
    if fmt == "Base85":
        return base64.b85decode(text.strip().encode("ascii"))
    if fmt == "URL":
        return urllib.parse.unquote_to_bytes(text)
    if fmt == "HTML Entities":
        return html.unescape(text).encode("utf-8")
    if fmt == "Unicode Escapes":
        return codecs.decode(text, "unicode_escape").encode("utf-8")
    if fmt == "Decimal Bytes":
        nums = [int(x) for x in re.split(r"[\s,;]+", text.strip()) if x]
        if any(n < 0 or n > 255 for n in nums):
            raise ValueError("Decimal byte values must be between 0 and 255.")
        return bytes(nums)
    if fmt == "Octal Bytes":
        nums = [int(x, 8) for x in re.split(r"[\s,;]+", text.strip()) if x]
        if any(n < 0 or n > 255 for n in nums):
            raise ValueError("Octal byte values must be between 0 and 377.")
        return bytes(nums)
    if fmt == "Morse":
        words = text.strip().split(" /")
        decoded = []
        for word in words:
            letters = word.strip().split()
            decoded.append("".join(MORSE.get(code, "?") for code in letters))
        return " ".join(decoded).encode("utf-8")
    if fmt == "Quoted-Printable":
        return quopri.decodestring(text.encode("ascii"))
    if fmt == "ROT13":
        return codecs.decode(text, "rot_13").encode("utf-8")
    if fmt == "ROT47":
        return rot47(text).encode("utf-8")
    raise ValueError(f"Unsupported input format: {fmt}")


def bytes_to_output(data: bytes, fmt: str) -> str:
    if fmt == "Text":
        return data.decode("utf-8", errors="replace")
    if fmt == "Hex":
        return data.hex(" ")
    if fmt == "Binary":
        return " ".join(f"{b:08b}" for b in data)
    if fmt == "Base64":
        return base64.b64encode(data).decode("ascii")
    if fmt == "Base32":
        return base64.b32encode(data).decode("ascii")
    if fmt == "Base58":
        return b58encode(data)
    if fmt == "Base85":
        return base64.b85encode(data).decode("ascii")
    if fmt == "URL":
        return urllib.parse.quote_from_bytes(data, safe="")
    if fmt == "HTML Entities":
        return html.escape(data.decode("utf-8", errors="replace"))
    if fmt == "Unicode Escapes":
        return data.decode("utf-8", errors="replace").encode("unicode_escape").decode("ascii")
    if fmt == "Decimal Bytes":
        return " ".join(str(b) for b in data)
    if fmt == "Octal Bytes":
        return " ".join(f"{b:03o}" for b in data)
    if fmt == "Morse":
        text = data.decode("utf-8", errors="replace").upper()
        return " / ".join(" ".join(MORSE_ENCODE.get(c, "") for c in word if c in MORSE_ENCODE) for word in text.split())
    if fmt == "Quoted-Printable":
        return quopri.encodestring(data).decode("ascii")
    if fmt == "ROT13":
        return codecs.encode(data.decode("utf-8", errors="replace"), "rot_13")
    if fmt == "ROT47":
        return rot47(data.decode("utf-8", errors="replace"))
    raise ValueError(f"Unsupported output format: {fmt}")


def detect_format(text: str) -> tuple[str, str]:
    s = text.strip()
    if not s:
        return "Text", "No input to analyze."
    if re.fullmatch(r"(?:[01]{8}[\s,_]*)+", s):
        return "Binary", "Looks like groups of 8 binary digits."
    hx = re.sub(r"(?:0x|\\x|\s|,|:|-)", "", s, flags=re.I)
    if len(hx) >= 2 and len(hx) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", hx):
        return "Hex", "Contains only hexadecimal digits and separators."
    if re.search(r"%[0-9a-fA-F]{2}", s):
        return "URL", "Contains percent-encoded byte sequences."
    if re.search(r"&(?:amp|lt|gt|quot|#\d+|#x[0-9a-fA-F]+);", s):
        return "HTML Entities", "Contains HTML character entities."
    if re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", s) and len(s) >= 8:
        try:
            decoded = base64.b64decode(s, validate=True)
            if base64.b64encode(decoded).decode().rstrip("=") == s.rstrip("="):
                return "Base64", "Valid Base64 candidate (heuristic; verify the result)."
        except Exception:
            pass
    if re.fullmatch(r"[A-Z2-7]+=*", s.upper()) and len(s) >= 8:
        try:
            base64.b32decode(s.upper())
            return "Base32", "Valid Base32 candidate (heuristic)."
        except Exception:
            pass
    if re.fullmatch(r"[0-9\s,;]+", s):
        vals = [x for x in re.split(r"[\s,;]+", s) if x]
        if vals and all(x.isdigit() and 0 <= int(x) <= 255 for x in vals):
            return "Decimal Bytes", "Looks like decimal byte values."
    return "Text", "No strong encoding match; treating input as UTF-8 text."


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((count/n) * math.log2(count/n) for count in counts.values())


def hexdump(data: bytes, limit: int = 512) -> str:
    rows = []
    view = data[:limit]
    for offset in range(0, len(view), 16):
        chunk = view[offset:offset+16]
        hx = " ".join(f"{b:02X}" for b in chunk).ljust(47)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        rows.append(f"{offset:08X}  {hx}  {asc}")
    if len(data) > limit:
        rows.append(f"... truncated; showing first {limit} of {len(data)} bytes")
    return "\n".join(rows) or "(empty file)"


def identify_file(data: bytes) -> str:
    signatures = [
        (b"\x7fELF", "ELF executable"), (b"MZ", "Windows PE/DOS executable header"),
        (b"PK\x03\x04", "ZIP archive / ZIP-based format"), (b"\x1f\x8b", "GZIP compressed data"),
        (b"%PDF", "PDF document"), (b"\x89PNG\r\n\x1a\n", "PNG image"),
        (b"GIF87a", "GIF image"), (b"GIF89a", "GIF image"), (b"\xff\xd8\xff", "JPEG image"),
        (b"SQLite format 3\x00", "SQLite database"), (b"-----BEGIN CERTIFICATE-----", "PEM certificate"),
        (b"\xa1\xb2\xc3\xd4", "PCAP capture (big-endian)"), (b"\xd4\xc3\xb2\xa1", "PCAP capture (little-endian)"),
        (b"\x0a\x0d\x0d\x0a", "PCAPNG capture"),
    ]
    for sig, name in signatures:
        if data.startswith(sig):
            return name
    if len(data) >= 4 and data[:2] == b"\x30\x82":
        return "Possible ASN.1 DER structure / certificate"
    return "Unknown or unrecognized file signature"


def parse_protobuf(data: bytes) -> str:
    rows, i = [], 0
    while i < len(data):
        start = i
        tag = 0
        shift = 0
        while True:
            if i >= len(data) or shift > 63:
                raise ValueError("Malformed Protobuf varint tag.")
            b = data[i]; i += 1
            tag |= (b & 0x7f) << shift
            if not b & 0x80:
                break
            shift += 7
        field, wire = tag >> 3, tag & 7
        if field == 0:
            raise ValueError("Invalid Protobuf field number 0.")
        if wire == 0:
            value = 0; shift = 0
            while True:
                if i >= len(data) or shift > 63:
                    raise ValueError("Malformed Protobuf varint value.")
                b = data[i]; i += 1
                value |= (b & 0x7f) << shift
                if not b & 0x80: break
                shift += 7
            desc = f"varint: {value}"
        elif wire == 1:
            if i + 8 > len(data): raise ValueError("Truncated 64-bit field.")
            value = data[i:i+8]; i += 8; desc = f"fixed64: {value.hex()}"
        elif wire == 2:
            length = 0; shift = 0
            while True:
                if i >= len(data) or shift > 63: raise ValueError("Malformed length varint.")
                b = data[i]; i += 1; length |= (b & 0x7f) << shift
                if not b & 0x80: break
                shift += 7
            if i + length > len(data): raise ValueError("Truncated length-delimited field.")
            value = data[i:i+length]; i += length
            printable = value.decode("utf-8", errors="replace")
            is_text = all(ch.isprintable() or ch in "\r\n\t" for ch in printable)
            desc = f"length-delimited ({length} bytes): {printable!r}" if is_text else f"length-delimited ({length} bytes): {value.hex()}"
        elif wire == 5:
            if i + 4 > len(data): raise ValueError("Truncated 32-bit field.")
            value = data[i:i+4]; i += 4; desc = f"fixed32: {value.hex()}"
        else:
            raise ValueError(f"Unsupported/reserved Protobuf wire type {wire} at offset {start}.")
        rows.append(f"offset 0x{start:04X} | field {field} | wire {wire} | {desc}")
        if len(rows) > 10000: raise ValueError("Too many fields; stopping.")
    return "\n".join(rows) or "No fields found."


def parse_cbor(data: bytes) -> str:
    def read_uint(ai: int, pos: int) -> tuple[int, int]:
        if ai < 24: return ai, pos
        sizes = {24: 1, 25: 2, 26: 4, 27: 8}
        if ai not in sizes: raise ValueError("Indefinite-length/reserved CBOR item is not supported in this viewer.")
        size = sizes[ai]
        if pos + size > len(data): raise ValueError("Truncated CBOR integer.")
        return int.from_bytes(data[pos:pos+size], "big"), pos + size

    def item(pos: int, depth: int = 0) -> tuple[object, int]:
        if depth > 64: raise ValueError("CBOR nesting too deep.")
        if pos >= len(data): raise ValueError("Unexpected end of CBOR data.")
        initial = data[pos]; pos += 1
        major, ai = initial >> 5, initial & 31
        if major in (0, 1):
            n, pos = read_uint(ai, pos); return (n if major == 0 else -1-n), pos
        if major in (2, 3):
            n, pos = read_uint(ai, pos)
            if pos + n > len(data): raise ValueError("Truncated CBOR string.")
            raw = data[pos:pos+n]; pos += n
            return (raw if major == 2 else raw.decode("utf-8", errors="replace")), pos
        if major == 4:
            n, pos = read_uint(ai, pos); arr = []
            for _ in range(n): v, pos = item(pos, depth+1); arr.append(v)
            return arr, pos
        if major == 5:
            n, pos = read_uint(ai, pos); obj = {}
            for _ in range(n): k, pos = item(pos, depth+1); v, pos = item(pos, depth+1); obj[str(k)] = v
            return obj, pos
        if major == 6:
            tag, pos = read_uint(ai, pos); val, pos = item(pos, depth+1); return {"_tag": tag, "value": val}, pos
        if major == 7:
            if ai == 20: return False, pos
            if ai == 21: return True, pos
            if ai == 22: return None, pos
            if ai == 23: return "undefined", pos
            if ai == 25:
                if pos+2>len(data): raise ValueError("Truncated float16")
                v=struct.unpack(">e", data[pos:pos+2])[0]; return v,pos+2
            if ai == 26:
                if pos+4>len(data): raise ValueError("Truncated float32")
                v=struct.unpack(">f", data[pos:pos+4])[0]; return v,pos+4
            if ai == 27:
                if pos+8>len(data): raise ValueError("Truncated float64")
                v=struct.unpack(">d", data[pos:pos+8])[0]; return v,pos+8
            return f"simple({ai})", pos
        raise ValueError("Unknown CBOR major type.")

    value, end = item(0)
    if end != len(data):
        return json.dumps(value, indent=2, default=lambda x: x.hex() if isinstance(x, bytes) else str(x)) + f"\n\nNote: {len(data)-end} trailing byte(s) not parsed."
    return json.dumps(value, indent=2, default=lambda x: x.hex() if isinstance(x, bytes) else str(x))


def parse_der(data: bytes) -> str:
    names = {0x01:"BOOLEAN",0x02:"INTEGER",0x03:"BIT STRING",0x04:"OCTET STRING",0x05:"NULL",0x06:"OBJECT IDENTIFIER",0x0C:"UTF8 STRING",0x13:"PRINTABLE STRING",0x16:"IA5 STRING",0x17:"UTC TIME",0x18:"GENERALIZED TIME",0x30:"SEQUENCE",0x31:"SET"}
    lines = []
    def walk(pos: int, end: int, depth: int) -> int:
        count = 0
        while pos < end and count < 1000:
            start = pos; tag = data[pos]; pos += 1
            if pos >= end: raise ValueError("Truncated DER length.")
            first = data[pos]; pos += 1
            if first < 128: length = first
            else:
                n = first & 0x7f
                if n == 0 or n > 4 or pos+n > end: raise ValueError("Invalid/unsupported DER length encoding.")
                length = int.from_bytes(data[pos:pos+n], "big"); pos += n
            value_start, value_end = pos, pos+length
            if value_end > end: raise ValueError("DER value exceeds enclosing structure.")
            label = names.get(tag, f"TAG 0x{tag:02X}")
            constructed = bool(tag & 0x20)
            preview = ""
            if not constructed:
                raw = data[value_start:value_end]
                if tag == 0x02: preview = f" value={int.from_bytes(raw, 'big', signed=bool(raw and raw[0]&128))}"
                elif tag in (0x0C,0x13,0x16,0x17,0x18): preview = f" value={raw.decode('utf-8', errors='replace')!r}"
                elif tag == 0x06 and raw: preview = f" oid-bytes={raw.hex()}"
                elif tag in (0x01,0x05): preview = f" value={raw.hex()}"
                else: preview = f" hex={raw[:24].hex()}{'…' if len(raw)>24 else ''}"
            lines.append("  "*depth + f"0x{start:04X}: {label}, length={length}{preview}")
            if constructed: walk(value_start, value_end, depth+1)
            pos = value_end; count += 1
        return pos
    walk(0, len(data), 0)
    return "\n".join(lines) or "Empty DER data."


def pcap_summary(data: bytes) -> str:
    if data.startswith(b"\x0a\x0d\x0d\x0a"):
        pos = 0; blocks = 0; total = 0
        while pos + 12 <= len(data):
            block_type = data[pos:pos+4]
            bom = data[pos+8:pos+12] if pos+12 <= len(data) else b""
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            length = struct.unpack(endian+"I", data[pos+4:pos+8])[0]
            if length < 12 or pos+length > len(data): break
            blocks += 1; total += length; pos += length
        return f"Format: PCAPNG\nBlocks counted: {blocks}\nParsed bytes: {total}\n\nThis is a structural summary, not full packet dissection."
    magics = {b"\xd4\xc3\xb2\xa1":"<", b"\xa1\xb2\xc3\xd4":">", b"\x4d\x3c\xb2\xa1":"<", b"\xa1\xb2\x3c\x4d":">"}
    endian = magics.get(data[:4])
    if not endian or len(data) < 24: raise ValueError("Not a recognized classic PCAP file.")
    major, minor, thiszone, sigfigs, snaplen, network = struct.unpack(endian+"HHIIII", data[4:24])
    pos = 24; packets = 0; captured = 0; malformed = 0
    while pos + 16 <= len(data):
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian+"IIII", data[pos:pos+16]); pos += 16
        if incl_len > len(data)-pos: malformed += 1; break
        pos += incl_len; packets += 1; captured += incl_len
    return (f"Format: classic PCAP\nVersion: {major}.{minor}\nByte order: {'little' if endian=='<' else 'big'}\n"
            f"Snap length: {snaplen}\nLink type: {network}\nPackets counted: {packets}\n"
            f"Captured packet bytes: {captured}\nMalformed/truncated records: {malformed}")


# Catalog is a searchable reference list. Some entries are references rather than built-in actions.
LIBRARY_GROUPS = {
    "Encodings": "Base64;Base32;Base58;Base85;Base16;Hexadecimal;Binary;Octal;Decimal Bytes;ASCII;UTF-8;UTF-16;UTF-32;Unicode Escapes;URL Encoding;HTML Entities;XML Entities;Quoted-Printable;MIME Encoding;Punycode;ROT13;ROT47;Caesar Cipher;Morse Code;Atbash;Vigenere;XOR;Percent Encoding;JWT;Base64URL",
    "Byte & number tools": "Hex Dump;Binary Viewer;Byte Array;Bitwise AND;Bitwise OR;Bitwise XOR;Bit Shift;Endianness;Big Endian;Little Endian;Integer;Signed Integer;Unsigned Integer;Float32;Float64;IEEE-754;ASCII Table;Unicode Codepoint;UTF-8 Inspector;Byte Frequency;Entropy;Printable Strings;Null Byte Inspector",
    "Hashes & checksums": "MD5;SHA-1;SHA-224;SHA-256;SHA-384;SHA-512;SHA-3;BLAKE2;CRC32;Adler-32;HMAC;Hash Identifier;Checksum Calculator;File Digest",
    "Structured data": "JSON Formatter;JSON Minifier;JSON Validator;YAML Parser;TOML Parser;XML Formatter;CSV to JSON;JSON to CSV;Protobuf Wire Decoder;CBOR Decoder;MessagePack Decoder;ASN.1 Parser;DER Inspector;PEM Inspector;JWT Decoder;URL Parser;HTML Parser",
    "Compression & archives": "GZIP Decompress;ZLIB Decompress;DEFLATE Decompress;ZIP Inspector;TAR Inspector;Base64 GZIP Chain;LZMA;BZIP2;Archive Metadata",
    "Networking": "IPv4 Parser;IPv6 Parser;CIDR Calculator;Subnet Calculator;IP Range Calculator;IP to Integer;Integer to IP;MAC Address Parser;DNS Record Parser;URL Components;TCP Port Reference;UDP Port Reference;PCAP Inspector;PCAPNG Inspector;Ethernet Frame;IPv4 Header;IPv6 Header;TCP Header;UDP Header",
    "Files & certificates": "File Signature Detector;Magic Bytes;File Type Guess;Hex File Viewer;Printable File Strings;File Entropy;PE Header;ELF Header;PDF Header;PNG Header;JPEG Header;ZIP Header;X.509 Certificate;DER Certificate;ASN.1 TLV Parser;Certificate Metadata",
    "Time & utilities": "Unix Timestamp;Epoch to Date;Date to Epoch;UTC Converter;ISO-8601 Parser;UUID Inspector;Random Hex Generator;Random Bytes;Regex Tester;Text Diff;Line Counter;Word Counter;Character Counter",
}
LIBRARY_ITEMS = [(group, item) for group, entries in LIBRARY_GROUPS.items() for item in entries.split(";")]


class CipherSuite(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title(f"{APP_NAME}  •  v{APP_VERSION}")
        self.geometry("1320x840")
        self.minsize(1080, 700)
        self.configure(fg_color="#0b1120")
        self.current_page = "converter"
        self.history = self._load_json(HISTORY_FILE, [])
        self.recipes = self._load_json(RECIPES_FILE, [])
        self._build_shell()
        self.show_page("converter")

    def _load_json(self, path: Path, fallback):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return fallback

    def _save_json(self, path: Path, value):
        path.write_text(json.dumps(value, indent=2, ensure_ascii=False), encoding="utf-8")

    def _build_shell(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.sidebar = ctk.CTkFrame(self, width=225, corner_radius=0, fg_color="#0f172a")
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)
        brand = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        brand.pack(fill="x", padx=22, pady=(25, 30))
        ctk.CTkLabel(brand, text="⬡", font=ctk.CTkFont(size=34, weight="bold"), text_color="#38bdf8").pack(side="left")
        titlebox = ctk.CTkFrame(brand, fg_color="transparent")
        titlebox.pack(side="left", padx=(10,0))
        ctk.CTkLabel(titlebox, text="CIPHER", font=ctk.CTkFont(size=17, weight="bold"), text_color="#f8fafc").pack(anchor="w")
        ctk.CTkLabel(titlebox, text="SUITE", font=ctk.CTkFont(size=17, weight="bold"), text_color="#38bdf8").pack(anchor="w")
        ctk.CTkLabel(self.sidebar, text="WORKSPACE", font=ctk.CTkFont(size=10, weight="bold"), text_color="#64748b").pack(anchor="w", padx=24, pady=(0,9))
        self.nav_buttons = {}
        navs = [("converter","⌘","Converter"),("analyzer","▣","File inspector"),("tools","⚙","Quick tools"),("library","▦","Operation library"),("history","◷","History & recipes")]
        for key, icon, label in navs:
            btn = ctk.CTkButton(self.sidebar, text=f"{icon}     {label}", anchor="w", height=43, corner_radius=10,
                                fg_color="transparent", hover_color="#1e293b", text_color="#cbd5e1",
                                font=ctk.CTkFont(size=13), command=lambda k=key: self.show_page(k))
            btn.pack(fill="x", padx=13, pady=3)
            self.nav_buttons[key] = btn
        ctk.CTkFrame(self.sidebar, fg_color="#243247", height=1).pack(fill="x", padx=20, pady=20)
        ctk.CTkLabel(self.sidebar, text="LOCAL WORKSPACE", font=ctk.CTkFont(size=10, weight="bold"), text_color="#64748b").pack(anchor="w", padx=24)
        ctk.CTkLabel(self.sidebar, text="Offline by design\nYour data stays on this device.", justify="left", font=ctk.CTkFont(size=11), text_color="#94a3b8").pack(anchor="w", padx=24, pady=(8,0))
        ctk.CTkLabel(self.sidebar, text=f"CIPHER SUITE  v{APP_VERSION}", font=ctk.CTkFont(size=10), text_color="#475569").pack(side="bottom", anchor="w", padx=23, pady=20)
        self.main = ctk.CTkFrame(self, fg_color="#0b1120", corner_radius=0)
        self.main.grid(row=0, column=1, sticky="nsew", padx=0, pady=0)
        self.main.grid_columnconfigure(0, weight=1)
        self.main.grid_rowconfigure(1, weight=1)
        self.header = ctk.CTkFrame(self.main, fg_color="transparent", height=84)
        self.header.grid(row=0, column=0, sticky="ew", padx=30, pady=(21,10))
        self.header.grid_columnconfigure(0, weight=1)
        self.page_title = ctk.CTkLabel(self.header, text="Converter", font=ctk.CTkFont(size=25, weight="bold"), text_color="#f8fafc")
        self.page_title.grid(row=0, column=0, sticky="w")
        self.page_subtitle = ctk.CTkLabel(self.header, text="Transform and inspect encoded data.", font=ctk.CTkFont(size=12), text_color="#94a3b8")
        self.page_subtitle.grid(row=1, column=0, sticky="w", pady=(4,0))
        self.status = ctk.CTkLabel(self.header, text="● READY", font=ctk.CTkFont(size=11, weight="bold"), text_color="#34d399")
        self.status.grid(row=0, column=1, rowspan=2, sticky="e", padx=(12,0))
        self.page_area = ctk.CTkFrame(self.main, fg_color="transparent")
        self.page_area.grid(row=1, column=0, sticky="nsew", padx=30, pady=(0,25))
        self.page_area.grid_columnconfigure(0, weight=1)
        self.page_area.grid_rowconfigure(0, weight=1)

    def show_page(self, page: str):
        self.current_page = page
        for key, btn in self.nav_buttons.items():
            active = key == page
            btn.configure(fg_color="#12304a" if active else "transparent", text_color="#7dd3fc" if active else "#cbd5e1")
        for child in self.page_area.winfo_children(): child.destroy()
        page_info = {
            "converter": ("Converter", "Encode, decode, and transform data between common representations."),
            "analyzer": ("File inspector", "Load a file for a local signature, entropy, byte, and format inspection."),
            "tools": ("Quick tools", "Run focused analysis and utility operations against text or bytes."),
            "library": ("Operation library", "Search the reference catalog for encodings, parsers, and analysis tools."),
            "history": ("History & recipes", "Restore recent work or save reusable conversion recipes."),
        }
        self.page_title.configure(text=page_info[page][0]); self.page_subtitle.configure(text=page_info[page][1])
        getattr(self, f"_build_{page}")()

    def card(self, parent, title: str, subtitle: str | None = None):
        frame = ctk.CTkFrame(parent, fg_color="#111c2f", corner_radius=14, border_width=1, border_color="#23334a")
        if title:
            ctk.CTkLabel(frame, text=title, font=ctk.CTkFont(size=14, weight="bold"), text_color="#e2e8f0").pack(anchor="w", padx=17, pady=(14,0))
        if subtitle:
            ctk.CTkLabel(frame, text=subtitle, font=ctk.CTkFont(size=11), text_color="#94a3b8").pack(anchor="w", padx=17, pady=(4,0))
        return frame

    def textbox(self, parent, height=190, placeholder=""):
        # CTkTextbox.placeholder_text is not supported by all CustomTkinter
        # releases. Keep the widget constructor version-compatible; the card
        # subtitle above each text area provides the usage hint instead.
        return ctk.CTkTextbox(
            parent,
            height=height,
            corner_radius=10,
            border_width=1,
            border_color="#26364d",
            fg_color="#0a1424",
            text_color="#dbeafe",
            font=ctk.CTkFont(family="Consolas", size=12),
            wrap="word",
        )

    def _build_converter(self):
        wrap = ctk.CTkFrame(self.page_area, fg_color="transparent")
        wrap.pack(fill="both", expand=True)
        wrap.grid_columnconfigure(0, weight=1, uniform="cols"); wrap.grid_columnconfigure(1, weight=1, uniform="cols")
        wrap.grid_rowconfigure(1, weight=1)
        bar = ctk.CTkFrame(wrap, fg_color="#111c2f", corner_radius=12)
        bar.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0,14))
        ctk.CTkLabel(bar, text="INPUT FORMAT", font=ctk.CTkFont(size=10, weight="bold"), text_color="#94a3b8").pack(side="left", padx=(15,7), pady=12)
        self.source_var = ctk.StringVar(value="Base64")
        self.dest_var = ctk.StringVar(value="Text")
        self.source_menu = ctk.CTkOptionMenu(bar, values=FORMATS, variable=self.source_var, width=160, height=32, fg_color="#1e3a5f", button_color="#2563eb", button_hover_color="#1d4ed8")
        self.source_menu.pack(side="left", padx=4, pady=8)
        ctk.CTkButton(bar, text="⇄", width=36, height=32, command=self.swap_formats, fg_color="#26364d", hover_color="#334963").pack(side="left", padx=8)
        ctk.CTkLabel(bar, text="OUTPUT FORMAT", font=ctk.CTkFont(size=10, weight="bold"), text_color="#94a3b8").pack(side="left", padx=(5,7))
        self.dest_menu = ctk.CTkOptionMenu(bar, values=FORMATS, variable=self.dest_var, width=160, height=32, fg_color="#164e63", button_color="#0891b2", button_hover_color="#0e7490")
        self.dest_menu.pack(side="left", padx=4, pady=8)
        ctk.CTkButton(bar, text="Detect", width=80, height=32, command=self.auto_detect, fg_color="#334155", hover_color="#475569").pack(side="right", padx=12)
        left = self.card(wrap, "SOURCE DATA", "Paste text or encoded data here.")
        left.grid(row=1, column=0, sticky="nsew", padx=(0,7))
        right = self.card(wrap, "RESULT", "Converted output appears here.")
        right.grid(row=1, column=1, sticky="nsew", padx=(7,0))
        self.input_box = self.textbox(left, 360, "Paste or type input data…")
        self.input_box.pack(fill="both", expand=True, padx=13, pady=13)
        self.output_box = self.textbox(right, 360, "Your result will appear here…")
        self.output_box.pack(fill="both", expand=True, padx=13, pady=13)
        actions = ctk.CTkFrame(wrap, fg_color="transparent")
        actions.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(14,0))
        ctk.CTkButton(actions, text="⚡  Convert", height=40, width=145, fg_color="#0284c7", hover_color="#0369a1", font=ctk.CTkFont(size=13, weight="bold"), command=self.convert).pack(side="left")
        ctk.CTkButton(actions, text="Copy result", height=40, fg_color="#1e293b", hover_color="#334155", command=self.copy_result).pack(side="left", padx=8)
        ctk.CTkButton(actions, text="Save recipe", height=40, fg_color="#1e293b", hover_color="#334155", command=self.save_recipe).pack(side="left")
        ctk.CTkButton(actions, text="Clear", height=40, fg_color="transparent", border_width=1, border_color="#334155", hover_color="#1e293b", command=self.clear_converter).pack(side="right")

    def set_box(self, box, text: str):
        box.delete("1.0", "end"); box.insert("1.0", text)

    def get_box(self, box) -> str:
        return box.get("1.0", "end-1c")

    def swap_formats(self):
        a, b = self.source_var.get(), self.dest_var.get()
        self.source_var.set(b); self.dest_var.set(a)
        old_in, old_out = self.get_box(self.input_box), self.get_box(self.output_box)
        self.set_box(self.input_box, old_out); self.set_box(self.output_box, old_in)

    def auto_detect(self):
        fmt, explanation = detect_format(self.get_box(self.input_box))
        self.source_var.set(fmt)
        self.status.configure(text=f"● DETECTED {fmt.upper()}", text_color="#fbbf24")
        messagebox.showinfo("Format detection", f"Suggested format: {fmt}\n\n{explanation}\n\nDetection is heuristic; verify the decoded output.", parent=self)

    def convert(self):
        raw = self.get_box(self.input_box)
        if not raw.strip():
            messagebox.showwarning(APP_NAME, "Enter some source data first.", parent=self); return
        try:
            data = input_to_bytes(raw, self.source_var.get())
            result = bytes_to_output(data, self.dest_var.get())
            self.set_box(self.output_box, result)
            self.status.configure(text="● CONVERSION COMPLETE", text_color="#34d399")
            self.add_history(self.source_var.get(), self.dest_var.get(), raw, result)
        except Exception as exc:
            self.status.configure(text="● CONVERSION ERROR", text_color="#fb7185")
            messagebox.showerror("Conversion failed", str(exc), parent=self)

    def copy_result(self):
        result = self.get_box(self.output_box)
        if not result: return
        self.clipboard_clear(); self.clipboard_append(result)
        self.status.configure(text="● COPIED TO CLIPBOARD", text_color="#34d399")

    def clear_converter(self):
        self.set_box(self.input_box, ""); self.set_box(self.output_box, "")
        self.status.configure(text="● READY", text_color="#34d399")

    def add_history(self, source, dest, raw, result, action="Convert"):
        self.history.insert(0, {"time": dt.datetime.now().isoformat(timespec="seconds"), "source": source, "dest": dest,
                                "input": raw[:3000], "output": result[:3000], "action": action})
        self.history = self.history[:100]
        self._save_json(HISTORY_FILE, self.history)

    def save_recipe(self):
        name = simpledialog.askstring("Save recipe", "Give this conversion recipe a name:", parent=self)
        if not name: return
        recipe = {"name": name.strip(), "source": self.source_var.get(), "dest": self.dest_var.get()}
        self.recipes = [r for r in self.recipes if r.get("name", "").lower() != name.strip().lower()]
        self.recipes.insert(0, recipe); self._save_json(RECIPES_FILE, self.recipes)
        self.status.configure(text="● RECIPE SAVED", text_color="#34d399")

    def _build_tools(self):
        tools = ["SHA-256", "SHA-512", "SHA-1", "MD5", "CRC32", "JSON Pretty Print", "JSON Minify", "JWT Decode (no verification)",
                 "GZIP Decompress", "Zlib Decompress", "Hexdump", "Printable Strings", "Entropy", "Unix Timestamp", "IPv4 / CIDR Info", "XOR (UTF-8 key)"]
        frame = self.card(self.page_area, "QUICK TOOLBOX", "Choose an operation, provide input, and run it locally.")
        frame.pack(fill="both", expand=True)
        row = ctk.CTkFrame(frame, fg_color="transparent"); row.pack(fill="x", padx=15, pady=(15,8))
        self.tool_var = ctk.StringVar(value=tools[0])
        ctk.CTkOptionMenu(row, values=tools, variable=self.tool_var, width=265, height=34).pack(side="left")
        self.tool_param = ctk.CTkEntry(row, placeholder_text="Optional parameter (e.g. XOR key)", width=260, height=34)
        self.tool_param.pack(side="left", padx=10)
        ctk.CTkButton(row, text="Run tool", width=110, height=34, fg_color="#0284c7", hover_color="#0369a1", command=self.run_tool).pack(side="left")
        grid = ctk.CTkFrame(frame, fg_color="transparent"); grid.pack(fill="both", expand=True, padx=15, pady=8); grid.grid_columnconfigure(0, weight=1); grid.grid_columnconfigure(1, weight=1); grid.grid_rowconfigure(0, weight=1)
        col1 = ctk.CTkFrame(grid, fg_color="transparent"); col1.grid(row=0,column=0,sticky="nsew",padx=(0,7))
        col2 = ctk.CTkFrame(grid, fg_color="transparent"); col2.grid(row=0,column=1,sticky="nsew",padx=(7,0))
        ctk.CTkLabel(col1,text="INPUT",font=ctk.CTkFont(size=10,weight="bold"),text_color="#94a3b8").pack(anchor="w",pady=(0,6))
        self.tool_input = self.textbox(col1, 390, "Enter text or encoded data…"); self.tool_input.pack(fill="both",expand=True)
        ctk.CTkLabel(col2,text="OUTPUT",font=ctk.CTkFont(size=10,weight="bold"),text_color="#94a3b8").pack(anchor="w",pady=(0,6))
        self.tool_output = self.textbox(col2, 390, "Tool output…"); self.tool_output.pack(fill="both",expand=True)
        ctk.CTkButton(frame,text="Copy output",fg_color="#1e293b",hover_color="#334155",command=lambda:self.copy_box(self.tool_output)).pack(anchor="e",padx=15,pady=(0,15))

    def run_tool(self):
        tool = self.tool_var.get(); text = self.get_box(self.tool_input); data = text.encode("utf-8", errors="replace"); param = self.tool_param.get()
        try:
            if tool.startswith("SHA-") or tool == "MD5": out = hashlib.new(tool.lower().replace("-", ""), data).hexdigest()
            elif tool == "CRC32": out = f"0x{zlib.crc32(data) & 0xffffffff:08X}"
            elif tool == "JSON Pretty Print": out = json.dumps(json.loads(text), indent=2, ensure_ascii=False)
            elif tool == "JSON Minify": out = json.dumps(json.loads(text), separators=(",", ":"), ensure_ascii=False)
            elif tool.startswith("JWT Decode"):
                parts=text.strip().split(".")
                if len(parts)!=3: raise ValueError("JWT must have three dot-separated segments.")
                def dec(s): return json.dumps(json.loads(base64.urlsafe_b64decode(s+"="*((4-len(s)%4)%4))),indent=2)
                out="HEADER\n"+dec(parts[0])+"\n\nPAYLOAD\n"+dec(parts[1])+"\n\nNOTE: Signature was not verified."
            elif tool == "GZIP Decompress": out = gzip.decompress(base64.b64decode(text.strip())).decode("utf-8",errors="replace")
            elif tool == "Zlib Decompress": out = zlib.decompress(base64.b64decode(text.strip())).decode("utf-8",errors="replace")
            elif tool == "Hexdump": out = hexdump(data, 8192)
            elif tool == "Printable Strings": out = "\n".join(x.decode("ascii", errors="replace") for x in re.findall(rb"[ -~]{4,}", data))
            elif tool == "Entropy": out = f"Shannon entropy: {entropy(data):.5f} bits/byte\nMaximum for a byte: 8.0 bits/byte\nBytes analyzed: {len(data)}\n\nEntropy alone does not identify encryption or malware."
            elif tool == "Unix Timestamp":
                stamp=float(text.strip()); out=dt.datetime.fromtimestamp(stamp,dt.timezone.utc).isoformat()+" (UTC)"
            elif tool == "IPv4 / CIDR Info":
                net=ipaddress.ip_network(text.strip(),strict=False); out=f"Network: {net}\nNetmask: {net.netmask}\nBroadcast: {net.broadcast_address}\nTotal addresses: {net.num_addresses}\nFirst: {net.network_address}\nLast: {net[-1]}"
            elif tool == "XOR (UTF-8 key)":
                if not param: raise ValueError("Enter a key in the parameter field.")
                key=param.encode(); out=bytes(b ^ key[i%len(key)] for i,b in enumerate(data)).hex(" ")
            else: out="Unsupported tool."
            self.set_box(self.tool_output, out); self.status.configure(text="● TOOL COMPLETE", text_color="#34d399")
            self.add_history(tool, "Output", text, out, action="Tool")
        except Exception as exc:
            self.status.configure(text="● TOOL ERROR", text_color="#fb7185")
            messagebox.showerror("Tool failed", str(exc), parent=self)

    def copy_box(self, box):
        value=self.get_box(box)
        if value: self.clipboard_clear(); self.clipboard_append(value); self.status.configure(text="● COPIED",text_color="#34d399")

    def _build_analyzer(self):
        frame = self.card(self.page_area, "FILE ANALYSIS", "Inspect files locally. Maximum file size: 50 MiB.")
        frame.pack(fill="both",expand=True)
        top=ctk.CTkFrame(frame,fg_color="transparent");top.pack(fill="x",padx=15,pady=15)
        ctk.CTkButton(top,text="＋  Choose file",height=36,fg_color="#0284c7",hover_color="#0369a1",command=self.choose_file).pack(side="left")
        self.file_label=ctk.CTkLabel(top,text="No file selected",text_color="#94a3b8",font=ctk.CTkFont(size=12));self.file_label.pack(side="left",padx=12)
        self.analysis_box=self.textbox(frame,500,"Choose a file to inspect its signature, entropy, printable strings, and hex contents.")
        self.analysis_box.pack(fill="both",expand=True,padx=15,pady=(0,15))

    def choose_file(self):
        path=filedialog.askopenfilename(parent=self,title="Choose a file to inspect")
        if not path:return
        try:
            p=Path(path); size=p.stat().st_size
            if size>MAX_FILE_SIZE: raise ValueError(f"File is {size:,} bytes. Limit is {MAX_FILE_SIZE:,} bytes (50 MiB).")
            data=p.read_bytes(); report=[f"FILE: {p.name}",f"SIZE: {len(data):,} bytes",f"TYPE GUESS: {identify_file(data)}",f"ENTROPY: {entropy(data):.5f} bits/byte","", "=== FORMAT-SPECIFIC INSPECTION ==="]
            if data.startswith((b"\xd4\xc3\xb2\xa1",b"\xa1\xb2\xc3\xd4",b"\x4d\x3c\xb2\xa1",b"\xa1\xb2\x3c\x4d",b"\x0a\x0d\x0d\x0a")):
                try: report.append(pcap_summary(data))
                except Exception as e: report.append(f"PCAP summary error: {e}")
            if data.startswith(b"-----BEGIN"):
                report.append("PEM text detected. For generic ASN.1 parsing, load a DER binary file or decode the PEM body first.")
            elif data[:1] == b"\x30":
                try: report.append("Generic ASN.1 / DER structure:\n"+parse_der(data))
                except Exception as e: report.append(f"DER parser note: {e}")
            if p.suffix.lower() in (".pb", ".proto.bin", ".protobuf"):
                try: report.append("Schema-less Protobuf wire view:\n"+parse_protobuf(data))
                except Exception as e: report.append(f"Protobuf parser note: {e}")
            if p.suffix.lower()==".cbor":
                try: report.append("CBOR view:\n"+parse_cbor(data))
                except Exception as e: report.append(f"CBOR parser note: {e}")
            strings=[s.decode("ascii",errors="replace") for s in re.findall(rb"[ -~]{4,}",data)[:80]]
            report.extend(["", "=== PRINTABLE STRINGS (first 80) ===", "\n".join(strings) if strings else "(none found)", "", "=== HEXDUMP (first 512 bytes) ===", hexdump(data)])
            self.set_box(self.analysis_box,"\n".join(report));self.file_label.configure(text=f"{p.name}  •  {len(data):,} bytes",text_color="#7dd3fc")
            self.status.configure(text="● FILE INSPECTED",text_color="#34d399")
        except Exception as exc: messagebox.showerror("File inspection failed",str(exc),parent=self)

    def _build_library(self):
        frame=self.card(self.page_area,"SEARCHABLE OPERATION CATALOG","Search common transformations, formats, parsers, and references.")
        frame.pack(fill="both",expand=True)
        searchrow=ctk.CTkFrame(frame,fg_color="transparent");searchrow.pack(fill="x",padx=15,pady=15)
        self.library_search=ctk.CTkEntry(searchrow,placeholder_text="Search e.g. base64, ASN.1, PCAP, SHA-256…",height=36)
        self.library_search.pack(side="left",fill="x",expand=True)
        self.library_search.bind("<KeyRelease>",lambda _e:self.refresh_library())
        self.library_count=ctk.CTkLabel(searchrow,text="",text_color="#94a3b8");self.library_count.pack(side="right",padx=12)
        self.library_list=ctk.CTkScrollableFrame(frame,fg_color="transparent");self.library_list.pack(fill="both",expand=True,padx=10,pady=(0,12))
        self.refresh_library()

    def refresh_library(self):
        if not hasattr(self,"library_list"):return
        for child in self.library_list.winfo_children():child.destroy()
        query=self.library_search.get().strip().lower()
        entries=[(g,n) for g,n in LIBRARY_ITEMS if query in n.lower() or query in g.lower()]
        self.library_count.configure(text=f"{len(entries)} entries")
        for group,name in entries:
            row=ctk.CTkFrame(self.library_list,fg_color="#111c2f",corner_radius=8)
            row.pack(fill="x",pady=3,padx=4)
            ctk.CTkLabel(row,text=name,font=ctk.CTkFont(size=12,weight="bold"),text_color="#e2e8f0").pack(side="left",padx=12,pady=10)
            ctk.CTkLabel(row,text=group,font=ctk.CTkFont(size=10),text_color="#7dd3fc").pack(side="right",padx=12)

    def _build_history(self):
        outer=ctk.CTkFrame(self.page_area,fg_color="transparent");outer.pack(fill="both",expand=True)
        outer.grid_columnconfigure(0,weight=1,uniform="columns");outer.grid_columnconfigure(1,weight=1,uniform="columns");outer.grid_rowconfigure(0,weight=1)
        hist=self.card(outer,"RECENT ACTIVITY","Recent conversions and quick tools are stored locally.");hist.grid(row=0,column=0,sticky="nsew",padx=(0,7))
        recipes=self.card(outer,"SAVED RECIPES","Reusable source → destination format pairs.");recipes.grid(row=0,column=1,sticky="nsew",padx=(7,0))
        histscroll=ctk.CTkScrollableFrame(hist,fg_color="transparent");histscroll.pack(fill="both",expand=True,padx=9,pady=9)
        if not self.history:ctk.CTkLabel(histscroll,text="No activity yet.",text_color="#94a3b8").pack(pady=20)
        for item in self.history[:50]:
            b=ctk.CTkButton(histscroll,text=f"{item.get('time','')}   •   {item.get('source','')} → {item.get('dest','')}\n{item.get('input','')[:70]}",height=55,anchor="w",fg_color="#17243a",hover_color="#24364f",command=lambda x=item:self.restore_history(x))
            b.pack(fill="x",pady=3)
        ctk.CTkButton(hist,text="Clear history",fg_color="#7f1d1d",hover_color="#991b1b",command=self.clear_history).pack(anchor="e",padx=13,pady=(0,13))
        recscroll=ctk.CTkScrollableFrame(recipes,fg_color="transparent");recscroll.pack(fill="both",expand=True,padx=9,pady=9)
        if not self.recipes:ctk.CTkLabel(recscroll,text="No saved recipes yet. Save one from Converter.",text_color="#94a3b8",wraplength=300).pack(pady=20)
        for recipe in self.recipes:
            b=ctk.CTkButton(recscroll,text=f"{recipe.get('name','Untitled')}\n{recipe.get('source','')} → {recipe.get('dest','')}",height=55,anchor="w",fg_color="#17243a",hover_color="#24364f",command=lambda x=recipe:self.restore_recipe(x))
            b.pack(fill="x",pady=3)
        ctk.CTkButton(recipes,text="Delete all recipes",fg_color="#7f1d1d",hover_color="#991b1b",command=self.clear_recipes).pack(anchor="e",padx=13,pady=(0,13))

    def restore_history(self,item):
        self.show_page("converter")
        self.source_var.set(item.get("source","Text") if item.get("source") in FORMATS else "Text")
        self.dest_var.set(item.get("dest","Text") if item.get("dest") in FORMATS else "Text")
        self.set_box(self.input_box,item.get("input",""));self.set_box(self.output_box,item.get("output",""))

    def restore_recipe(self,item):
        self.show_page("converter")
        self.source_var.set(item.get("source","Text"));self.dest_var.set(item.get("dest","Text"))

    def clear_history(self):
        if messagebox.askyesno("Clear history","Delete all locally saved history entries?",parent=self):
            self.history=[];self._save_json(HISTORY_FILE,self.history);self.show_page("history")

    def clear_recipes(self):
        if messagebox.askyesno("Delete recipes","Delete all saved recipes?",parent=self):
            self.recipes=[];self._save_json(RECIPES_FILE,self.recipes);self.show_page("history")


if __name__ == "__main__":
    ctk.set_appearance_mode("Dark")
    ctk.set_default_color_theme("blue")
    app = CipherSuite()
    app.mainloop()
