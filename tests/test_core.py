import importlib.util
import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "cipher_suite.py"

# The pure conversion/parser helpers can be tested without opening a GUI.
# If CustomTkinter isn't installed in the test environment, provide only the
# base class symbol needed while importing the module; tests never instantiate it.
try:
    import customtkinter  # noqa: F401
except ModuleNotFoundError:
    fake = types.ModuleType("customtkinter")
    fake.CTk = object
    sys.modules["customtkinter"] = fake

spec = importlib.util.spec_from_file_location("cipher_suite_under_test", SOURCE)
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)


class ConversionTests(unittest.TestCase):
    def test_base64_to_text(self):
        data = app.input_to_bytes("SGVsbG8gV29ybGQ=", "Base64")
        self.assertEqual(app.bytes_to_output(data, "Text"), "Hello World")

    def test_hex_to_text(self):
        data = app.input_to_bytes("48 65 6c 6c 6f", "Hex")
        self.assertEqual(app.bytes_to_output(data, "Text"), "Hello")

    def test_binary_to_text(self):
        data = app.input_to_bytes("01001000 01101001", "Binary")
        self.assertEqual(app.bytes_to_output(data, "Text"), "Hi")

    def test_base58_round_trip(self):
        for raw in (b"", b"hello", b"\x00\x00abc", bytes(range(256))):
            self.assertEqual(app.b58decode(app.b58encode(raw)), raw)

    def test_url_round_trip(self):
        raw = b"hello world & test"
        encoded = app.bytes_to_output(raw, "URL")
        self.assertEqual(app.input_to_bytes(encoded, "URL"), raw)

    def test_html_round_trip(self):
        raw = b"<hello & goodbye>"
        encoded = app.bytes_to_output(raw, "HTML Entities")
        self.assertEqual(app.input_to_bytes(encoded, "HTML Entities"), raw)

    def test_rot13(self):
        data = app.input_to_bytes("Uryyb", "ROT13")
        self.assertEqual(app.bytes_to_output(data, "Text"), "Hello")

    def test_detect_base64(self):
        self.assertEqual(app.detect_format("SGVsbG8gV29ybGQ=")[0], "Base64")

    def test_entropy_empty(self):
        self.assertEqual(app.entropy(b""), 0.0)

    def test_hexdump(self):
        self.assertIn("48 65 6C 6C 6F", app.hexdump(b"Hello"))

    def test_file_signature(self):
        self.assertEqual(app.identify_file(b"%PDF-1.7"), "PDF document")

    def test_protobuf_wire_view(self):
        # Field 1, wire type 2, length 3, payload 'hey'.
        result = app.parse_protobuf(b"\x0a\x03hey")
        self.assertIn("field 1", result)
        self.assertIn("hey", result)

    def test_cbor_map(self):
        # {"a": 1}
        result = app.parse_cbor(bytes.fromhex("a1 61 61 01"))
        self.assertIn('"a": 1', result)

    def test_der_sequence_integer(self):
        # SEQUENCE { INTEGER 42 }
        result = app.parse_der(bytes.fromhex("30 03 02 01 2a"))
        self.assertIn("SEQUENCE", result)
        self.assertIn("value=42", result)

    def test_classic_pcap_summary(self):
        header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
        packet = struct.pack("<IIII", 1, 0, 4, 4) + b"abcd"
        result = app.pcap_summary(header + packet)
        self.assertIn("Packets counted: 1", result)


if __name__ == "__main__":
    unittest.main()
