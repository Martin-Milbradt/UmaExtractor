# /// script
# requires-python = ">=3.10"
# dependencies = ["msgpack"]
# ///
"""Find a specific character by rank_score and show what MsgPack context it lives in."""
import ctypes
import subprocess
import sys

import msgpack

TARGET_RANK_SCORE = int(sys.argv[1]) if len(sys.argv) > 1 else 15767

kernel32 = ctypes.windll.kernel32
kernel32.OpenProcess.restype = ctypes.c_void_p
kernel32.VirtualQueryEx.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
]
kernel32.VirtualQueryEx.restype = ctypes.c_size_t
kernel32.ReadProcessMemory.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
    ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
]
kernel32.ReadProcessMemory.restype = ctypes.c_int


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", ctypes.c_ulong), ("RegionSize", ctypes.c_size_t),
        ("State", ctypes.c_ulong), ("Protect", ctypes.c_ulong), ("Type", ctypes.c_ulong),
    ]


def find_pid():
    out = subprocess.check_output(
        ["tasklist", "/fo", "csv", "/fi", "imagename eq UmamusumePrettyDerby.exe"],
        text=True, stderr=subprocess.DEVNULL,
    )
    for line in out.strip().splitlines()[1:]:
        parts = line.strip('"').split('","')
        if len(parts) >= 2:
            return int(parts[1])
    return None


def get_regions(handle):
    regions = []
    addr = 0
    mbi = MBI()
    sz = ctypes.sizeof(mbi)
    while kernel32.VirtualQueryEx(handle, ctypes.c_void_p(addr), ctypes.byref(mbi), sz):
        base = mbi.BaseAddress or 0
        size = mbi.RegionSize
        if mbi.State == 0x1000 and mbi.Protect in (0x04, 0x08) and size >= 256 * 1024:
            regions.append((base, size))
        addr = base + size
        if addr <= base:
            break
    return regions


def read_mem(handle, base, size):
    buf = ctypes.create_string_buffer(size)
    n = ctypes.c_size_t(0)
    if kernel32.ReadProcessMemory(handle, ctypes.c_void_p(base), buf, size, ctypes.byref(n)):
        return buf.raw[:n.value]
    return None


def extract_msgpack_key(data: bytes, offset: int) -> str | None:
    """Walk backwards from offset to find a MsgPack string key."""
    for back in range(1, min(65, offset + 1)):
        pos = offset - back
        b = data[pos]
        if 0xA0 <= b <= 0xBF:
            slen = b - 0xA0
            start = pos + 1
            end = start + slen
            if start <= offset < end <= len(data):
                try:
                    return data[start:end].decode("ascii")
                except Exception:
                    pass
            break
        if b == 0xD9 and pos + 1 <= offset:
            slen = data[pos + 1]
            start = pos + 2
            end = start + slen
            if start <= offset < end <= len(data):
                try:
                    return data[start:end].decode("ascii")
                except Exception:
                    pass
            break
    return None


def main():
    pid = find_pid()
    if not pid:
        print("Game not found")
        return 1
    print(f"PID: {pid}, searching for rank_score={TARGET_RANK_SCORE}")

    handle = kernel32.OpenProcess(0x0010 | 0x0400, False, pid)
    if not handle:
        print("Cannot open process")
        return 1

    try:
        regions = get_regions(handle)
        regions.sort(key=lambda r: r[1], reverse=True)
        print(f"{len(regions)} regions")

        # MsgPack encodings for the rank_score value
        # rank_score key: fixstr(10) + "rank_score" = AA 72 61 6E 6B 5F 73 63 6F 72 65
        rs_key = b"\xaarank_score"

        # Value encoding for TARGET_RANK_SCORE as uint16: CD XX XX
        val_bytes_u16 = b"\xcd" + TARGET_RANK_SCORE.to_bytes(2, "big")
        # As int16 (if positive and < 32768): D1 XX XX
        val_bytes_i16 = b"\xd1" + TARGET_RANK_SCORE.to_bytes(2, "big")
        # As uint32: CE 00 00 XX XX
        val_bytes_u32 = b"\xce" + TARGET_RANK_SCORE.to_bytes(4, "big")

        # Search for rank_score key + value patterns
        search_patterns = [
            ("rank_score+uint16", rs_key + val_bytes_u16),
            ("rank_score+int16", rs_key + val_bytes_i16),
            ("rank_score+uint32", rs_key + val_bytes_u32),
        ]

        # Also search for user_trained_chara key nearby
        rental_key = b"\xb2user_trained_chara"

        for base, size in regions:
            data = read_mem(handle, base, size)
            if not data:
                continue

            for label, pattern in search_patterns:
                off = 0
                while True:
                    idx = data.find(pattern, off)
                    if idx == -1:
                        break

                    print(f"\n=== Found {label} at region base=0x{base:x} offset={idx} ===")

                    # Show surrounding MsgPack keys (look backwards for nearby keys)
                    # Read 512 bytes before and try to find keys
                    window_start = max(0, idx - 512)
                    nearby_keys = []
                    for probe_off in range(window_start, idx, 1):
                        b = data[probe_off]
                        if 0xA0 <= b <= 0xBF:
                            slen = b - 0xA0
                            s = probe_off + 1
                            e = s + slen
                            if e <= len(data):
                                try:
                                    k = data[s:e].decode("ascii")
                                    if k.isidentifier():
                                        nearby_keys.append((probe_off - idx, k))
                                except Exception:
                                    pass
                        elif b == 0xD9 and probe_off + 1 < len(data):
                            slen = data[probe_off + 1]
                            s = probe_off + 2
                            e = s + slen
                            if e <= len(data) and slen < 64:
                                try:
                                    k = data[s:e].decode("ascii")
                                    if k.isidentifier():
                                        nearby_keys.append((probe_off - idx, k))
                                except Exception:
                                    pass

                    print("  Nearby MsgPack keys (offset relative to rank_score):")
                    for rel_off, key in nearby_keys[-30:]:
                        print(f"    {rel_off:+5d}  {key}")

                    # Check if user_trained_chara key is nearby
                    search_window = data[max(0, idx - 2048):idx + 2048]
                    utc_pos = search_window.find(rental_key)
                    if utc_pos >= 0:
                        print(f"  user_trained_chara key found {utc_pos - min(2048, idx)} bytes relative")
                    else:
                        print(f"  user_trained_chara key NOT found within 2KB")

                    # Try to unpack from user_trained_chara if found nearby
                    if utc_pos >= 0:
                        abs_utc = max(0, idx - 2048) + utc_pos
                        vstart = abs_utc + len(rental_key)
                        chunk = data[vstart:vstart + 512 * 1024]
                        try:
                            unpacker = msgpack.Unpacker(raw=False)
                            unpacker.feed(chunk)
                            val = unpacker.unpack()
                            print(f"  Unpacked type: {type(val).__name__}")
                            if isinstance(val, dict):
                                print(f"  Keys: {sorted(val.keys())}")
                                print(f"  card_id={val.get('card_id')}, rank_score={val.get('rank_score')}")
                            else:
                                print(f"  Value: {val!r:.200}")
                        except Exception as e:
                            print(f"  Unpack failed: {e}")

                    off = idx + 1

        print("\nDone.")
        return 0
    finally:
        kernel32.CloseHandle(handle)


if __name__ == "__main__":
    sys.exit(main())
