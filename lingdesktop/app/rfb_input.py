"""Track RFB 3.8 message boundaries and apply per-viewer input permissions."""

import struct


class RfbInputFilter:
    MAX_CLIPBOARD_BYTES = 1024 * 1024

    def __init__(self) -> None:
        self._handshake = bytearray()
        self._ready = False
        self._pending = bytearray()
        self._pending_input = False
        self._keys: dict[tuple[int, bytes], bytes] = {}
        self._pointer_release = b""

    def process(self, chunk: bytes, *, allow_input: bool) -> bytes:
        if not chunk:
            return b""
        out = bytearray()
        if not self._ready:
            # Xvnc accepts security type None on its private Unix socket.
            if len(self._handshake) < 12:
                count = min(len(chunk), 12 - len(self._handshake))
                self._handshake.extend(chunk[:count])
                chunk = chunk[count:]
                if len(self._handshake) < 12:
                    return b""
                if self._handshake != b"RFB 003.008\n":
                    raise ValueError("Unsupported RFB version")
                out.extend(self._handshake)
            if len(self._handshake) == 12 and chunk:
                if chunk[0] != 1:
                    raise ValueError("Unsupported RFB security type")
                self._handshake.append(1)
                out.append(1)
                chunk = chunk[1:]
            if len(self._handshake) == 13 and chunk:
                # Shared flag protects every viewer and the existing desktop.
                self._ready = True
                out.append(1)
                chunk = chunk[1:]
        if not chunk:
            return bytes(out)

        had_partial = bool(self._pending)
        self._pending.extend(chunk)
        offset = 0
        while offset < len(self._pending):
            frame_allowed = allow_input and (not had_partial or self._pending_input)
            size = self._message_length(self._pending, offset)
            if size is None or offset + size > len(self._pending):
                self._pending_input = frame_allowed
                break
            frame = bytes(self._pending[offset:offset + size])
            kind = frame[0]
            if kind in (0, 2, 3, 150, 248):
                out.extend(frame)
            elif frame_allowed:
                self._remember_releases(frame)
                out.extend(frame)
            offset += size
            had_partial = False
        del self._pending[:offset]
        return bytes(out)

    @classmethod
    def _message_length(cls, buf: bytearray, index: int) -> int | None:
        available = len(buf) - index
        kind = buf[index]
        if kind in (0, 3, 4, 150):
            return {0: 20, 3: 10, 4: 8, 150: 10}[kind]
        if kind == 2:
            return 4 + struct.unpack_from("!H", buf, index + 2)[0] * 4 if available >= 4 else None
        if kind == 5:
            return 6 + bool(buf[index + 1] & 0x80) if available >= 2 else None
        if kind == 6:
            if available < 8:
                return None
            # The extension stores compressed clipboard messages with a negative length.
            size = abs(struct.unpack_from("!i", buf, index + 4)[0])
            if size > cls.MAX_CLIPBOARD_BYTES:
                raise ValueError("RFB clipboard exceeds size limit")
            return 8 + size
        if kind == 248:  # ClientFence
            return 9 + buf[index + 8] if available >= 9 else None
        if kind == 251:  # SetDesktopSize
            return 8 + buf[index + 6] * 16 if available >= 8 else None
        if kind == 255:  # QEMU Extended Key Event
            if available < 2:
                return None
            if buf[index + 1] == 0:
                return 12
        raise ValueError("Unsupported RFB message")

    def _remember_releases(self, frame: bytes) -> None:
        kind = frame[0]
        if kind == 4:
            key = (kind, frame[4:8])
            if frame[1]:
                self._keys[key] = b"\x04\x00\x00\x00" + frame[4:8]
            else:
                self._keys.pop(key, None)
        elif kind == 255:
            key = (kind, frame[8:12])
            if frame[2:4] != b"\x00\x00":
                self._keys[key] = b"\xff\x00\x00\x00" + frame[4:12]
            else:
                self._keys.pop(key, None)
        elif kind == 5:
            self._pointer_release = b"\x05\x00" + frame[2:6] if frame[1] & 0x7f or any(frame[6:]) else b""

    def release_input(self) -> bytes:
        self._pending_input = False
        frames = b"".join(self._keys.values()) + self._pointer_release
        self._keys.clear()
        self._pointer_release = b""
        return frames
