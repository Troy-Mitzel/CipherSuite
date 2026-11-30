# Cipher Suite 3.0 (compatibility fix)

A local Python desktop utility for encoding/decoding, quick data tools, and basic file inspection.

## Fix included

This build removes the unsupported `placeholder_text` argument from `CTkTextbox`. Some CustomTkinter versions reject that argument, which caused the startup error reported by the user. The text areas still work normally; the short usage hints appear in the section labels/subtitles.

## Requirements

- Windows 10/11
- Python 3.10 or newer
- CustomTkinter 5.2.2 or newer (recommended)

## Install / update dependency

Open a terminal in this folder and run:

```powershell
py -m pip install --upgrade -r requirements.txt
```

If the `py` launcher is unavailable, use:

```powershell
python -m pip install --upgrade -r requirements.txt
```

## Run

```powershell
py -3 cipher_suite.py
```

Or double-click `run_windows.bat`.

## Included features

- Converter: Text, Hex, Binary, Base64, Base32, Base58, Base85, URL, HTML entities, Unicode escapes, decimal/octal bytes, Morse, quoted-printable, ROT13, ROT47.
- Quick tools: MD5, SHA hashes, CRC32, JSON formatting/minification, JWT header/payload decoding (no signature verification), GZIP/Zlib decompression, hexdump, printable strings, entropy, Unix timestamp, IPv4/CIDR information, XOR.
- File inspector: file signature guess, entropy, printable strings, hexdump, basic classic PCAP/PCAPNG summaries, generic ASN.1/DER structure view, schema-less Protobuf wire view, and CBOR inspection for supported definite-length items.
- Searchable operation reference catalog.
- Local history and saved conversion recipes.

## Important limitations

- The operation library includes reference entries; not every catalog entry is an executable tool.
- PCAP/PCAPNG support is a basic structural summary, not full protocol dissection like Wireshark.
- Protobuf field names require a schema; the built-in view only interprets wire types.
- The CBOR parser does not support indefinite-length items.
- ASN.1/DER viewing is structural and does not validate certificate trust or signatures.
- JWT decoding does not verify the token signature.
- History stores local input/output previews under `~/.cipher_suite/history.json`. Avoid entering secrets unless you want those previews retained locally.

## Tests

Run the core helper tests with:

```powershell
py -m unittest discover -s tests -v
```

The GUI itself requires a desktop session and a working Tk installation.
