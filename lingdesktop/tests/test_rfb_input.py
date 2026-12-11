import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
from rfb_input import RfbInputFilter


class RfbInputFilterTests(unittest.TestCase):
    def setUp(self):
        self.bridge = RfbInputFilter()
        self.assertEqual(self.bridge.process(b"RFB 003.008\n", allow_input=False), b"RFB 003.008\n")
        self.assertEqual(self.bridge.process(b"\x01", allow_input=False), b"\x01")
        self.assertEqual(self.bridge.process(b"\x00", allow_input=False), b"\x01")

    def test_viewer_continues_receiving_updates(self):
        fence = bytes([248, 0, 0, 0, 0, 0, 0, 0, 1, 11])
        continuous = struct.pack("!BBHHHH", 150, 1, 0, 0, 1280, 720)
        request = struct.pack("!BBHHHH", 3, 0, 0, 0, 1280, 720)
        self.assertEqual(self.bridge.process(fence[:5], allow_input=False), b"")
        self.assertEqual(
            self.bridge.process(fence[5:] + continuous + request, allow_input=False),
            fence + continuous + request,
        )

    def test_viewer_pointer_and_keyboard_are_filtered(self):
        key = struct.pack("!BBHI", 4, 1, 0, 0x61)
        qemu_key = struct.pack("!BBHII", 255, 0, 1, 0x61, 30)
        pointer = struct.pack("!BBHHB", 5, 0x80, 25, 50, 1)
        self.assertEqual(self.bridge.process(key + qemu_key + pointer, allow_input=False), b"")

    def test_handoff_releases_pressed_buttons_and_keys(self):
        pointer = struct.pack("!BBHH", 5, 1, 25, 50)
        key = struct.pack("!BBHI", 4, 1, 0, 0x61)
        self.assertEqual(self.bridge.process(key + pointer, allow_input=True), key + pointer)
        self.assertEqual(
            self.bridge.release_input(),
            struct.pack("!BBHI", 4, 0, 0, 0x61) + struct.pack("!BBHH", 5, 0, 25, 50),
        )
        self.assertEqual(self.bridge.release_input(), b"")

    def test_partial_input_keeps_original_authorization(self):
        pointer = struct.pack("!BBHH", 5, 1, 25, 50)
        self.assertEqual(self.bridge.process(pointer[:3], allow_input=False), b"")
        self.assertEqual(self.bridge.process(pointer[3:], allow_input=True), b"")
        self.assertEqual(self.bridge.process(pointer[:3], allow_input=True), b"")
        self.assertEqual(self.bridge.release_input(), b"")
        self.assertEqual(self.bridge.process(pointer[3:], allow_input=True), b"")


if __name__ == "__main__":
    unittest.main()
