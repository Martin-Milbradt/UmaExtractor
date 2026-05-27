# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Probe Umamusume's memory for MsgPack character-related keys.

Reads process memory directly via ReadProcessMemory (no Frida JS scanning).
Much faster than the Frida approach.
"""
import ctypes
from ctypes import wintypes
import re
import subprocess
import sys

TARGET_NAMES = ["UmamusumePrettyDerby.exe"]

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE_READWRITE = 0x40

kernel32 = ctypes.windll.kernel32


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


kernel32.VirtualQueryEx.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p,
    ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t,
]
kernel32.VirtualQueryEx.restype = ctypes.c_size_t

kernel32.ReadProcessMemory.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
    ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
]
kernel32.ReadProcessMemory.restype = wintypes.BOOL


def find_game_pid():
    for name in TARGET_NAMES:
        try:
            output = subprocess.check_output(
                ["tasklist", "/fo", "csv", "/fi", f"imagename eq {name}"],
                text=True, stderr=subprocess.DEVNULL,
            )
            for line in output.strip().splitlines()[1:]:
                parts = line.strip('"').split('","')
                if len(parts) >= 2:
                    return int(parts[1])
        except Exception:
            continue
    return None


def enumerate_rw_regions(handle, min_size=256 * 1024, max_size=500 * 1024 * 1024):
    regions: list[tuple[int, int]] = []
    address = 0
    mbi = MEMORY_BASIC_INFORMATION()
    mbi_size = ctypes.sizeof(mbi)
    rw_protections = {PAGE_READWRITE, PAGE_EXECUTE_READWRITE, PAGE_WRITECOPY}

    while True:
        result = kernel32.VirtualQueryEx(handle, ctypes.c_void_p(address), ctypes.byref(mbi), mbi_size)
        if result == 0:
            break
        base = mbi.BaseAddress or 0
        size = mbi.RegionSize
        if mbi.State == MEM_COMMIT and mbi.Protect in rw_protections and min_size <= size <= max_size:
            regions.append((base, size))
        address = base + size
        if address <= base:
            break

    return regions


def read_region(handle, base, size):
    buf = ctypes.create_string_buffer(size)
    bytes_read = ctypes.c_size_t(0)
    ok = kernel32.ReadProcessMemory(handle, ctypes.c_void_p(base), buf, size, ctypes.byref(bytes_read))
    if ok and bytes_read.value > 0:
        return buf.raw[: bytes_read.value]
    return None


def extract_msgpack_key(data: bytes, match_offset: int) -> str | None:
    """Walk backwards from match_offset to find a MsgPack string header, return the full key."""
    for back in range(1, min(65, match_offset + 1)):
        pos = match_offset - back
        byte = data[pos]

        # fixstr: 0xA0-0xBF, length = byte - 0xA0
        if 0xA0 <= byte <= 0xBF:
            str_len = byte - 0xA0
            str_start = pos + 1
            str_end = str_start + str_len
            if str_start <= match_offset < str_end <= len(data):
                try:
                    text = data[str_start:str_end].decode("ascii")
                    if re.fullmatch(r"[a-z_][a-z_0-9]*", text):
                        return text
                except (UnicodeDecodeError, ValueError):
                    pass
            break  # found a header byte, stop looking further

        # str8: 0xD9 + 1-byte length
        if byte == 0xD9 and pos + 1 <= match_offset:
            str_len = data[pos + 1]
            str_start = pos + 2
            str_end = str_start + str_len
            if str_start <= match_offset < str_end <= len(data):
                try:
                    text = data[str_start:str_end].decode("ascii")
                    if re.fullmatch(r"[a-z_][a-z_0-9]*", text):
                        return text
                except (UnicodeDecodeError, ValueError):
                    pass
            break

    return None


SEARCH_PATTERNS = [
    b"_chara",
    b"rental",
    b"friend_info",
    b"practice_partner",
    b"follow",
    b"_array",
    b"_info",
]


def search_region(data: bytes) -> dict[str, int]:
    found: dict[str, int] = {}
    for pattern in SEARCH_PATTERNS:
        start = 0
        while True:
            idx = data.find(pattern, start)
            if idx == -1:
                break
            key = extract_msgpack_key(data, idx)
            if key:
                found[key] = found.get(key, 0) + 1
            start = idx + 1
    return found


def main():
    print("=== Umamusume Memory Key Probe (ReadProcessMemory) ===")

    pid = find_game_pid()
    if pid is None:
        print("[X] Game not found. Make sure UmamusumePrettyDerby.exe is running.")
        return 1
    print(f"[OK] Found game (PID {pid})")

    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        print("[X] Could not open process. Try running as administrator.")
        return 1

    try:
        print("Enumerating memory regions...")
        regions = enumerate_rw_regions(handle)
        regions.sort(key=lambda r: r[1], reverse=True)
        total_mb = sum(s for _, s in regions) / (1024 * 1024)
        print(f"[OK] {len(regions)} RW regions, {total_mb:.0f} MB total")

        all_keys: dict[str, int] = {}
        for i, (base, size) in enumerate(regions):
            print(f"  Scanning {i + 1}/{len(regions)} ({size // 1024}KB)...", end="\r")
            data = read_region(handle, base, size)
            if data:
                for key, count in search_region(data).items():
                    all_keys[key] = all_keys.get(key, 0) + count

        print()
        print("\n=== RESULTS ===")
        if all_keys:
            for key, count in sorted(all_keys.items(), key=lambda x: -x[1]):
                print(f"  {key:50s} {count:6d}x")
        else:
            print("  No character-related MsgPack keys found.")
            print("  Make sure you're on a screen showing character data.")

        return 0
    finally:
        kernel32.CloseHandle(handle)


if __name__ == "__main__":
    sys.exit(main())
