# /// script
# requires-python = ">=3.10"
# dependencies = ["msgpack"]
# ///
"""Diagnose what rental character data is in memory and compare field sets."""
import ctypes
import json
import subprocess
import sys

import msgpack

# Reuse the memory reading setup from extract_umas
TARGET_NAMES = ["UmamusumePrettyDerby.exe"]
VM_READ = 0x0010
QUERY_INFO = 0x0400
MEM_COMMIT = 0x1000
PAGE_RW = 0x04
PAGE_WC = 0x08
RENTAL_KEY = b"\xb2user_trained_chara"

kernel32 = ctypes.windll.kernel32


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", ctypes.c_ulong),
        ("RegionSize", ctypes.c_size_t),
        ("State", ctypes.c_ulong),
        ("Protect", ctypes.c_ulong),
        ("Type", ctypes.c_ulong),
    ]


kernel32.OpenProcess.restype = ctypes.c_void_p
kernel32.VirtualQueryEx.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t,
]
kernel32.VirtualQueryEx.restype = ctypes.c_size_t
kernel32.ReadProcessMemory.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
    ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
]
kernel32.ReadProcessMemory.restype = ctypes.c_int


def find_pid():
    for name in TARGET_NAMES:
        try:
            out = subprocess.check_output(
                ["tasklist", "/fo", "csv", "/fi", f"imagename eq {name}"],
                text=True, stderr=subprocess.DEVNULL,
            )
            for line in out.strip().splitlines()[1:]:
                parts = line.strip('"').split('","')
                if len(parts) >= 2:
                    return int(parts[1])
        except Exception:
            continue
    return None


def get_regions(handle):
    regions = []
    addr = 0
    mbi = MBI()
    sz = ctypes.sizeof(mbi)
    while True:
        if kernel32.VirtualQueryEx(handle, ctypes.c_void_p(addr), ctypes.byref(mbi), sz) == 0:
            break
        base = mbi.BaseAddress or 0
        size = mbi.RegionSize
        if mbi.State == MEM_COMMIT and mbi.Protect in (PAGE_RW, PAGE_WC) and size >= 256 * 1024:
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


def main():
    pid = find_pid()
    if not pid:
        print("Game not found")
        return 1
    print(f"PID: {pid}")

    handle = kernel32.OpenProcess(VM_READ | QUERY_INFO, False, pid)
    if not handle:
        print("Cannot open process")
        return 1

    try:
        regions = get_regions(handle)
        regions.sort(key=lambda r: r[1], reverse=True)
        print(f"{len(regions)} regions, {sum(s for _, s in regions) / 1024 / 1024:.0f} MB")

        all_chars = []
        errors = 0

        for base, size in regions:
            data = read_mem(handle, base, size)
            if not data:
                continue
            offset = 0
            while True:
                idx = data.find(RENTAL_KEY, offset)
                if idx == -1:
                    break
                vstart = idx + len(RENTAL_KEY)
                chunk = data[vstart:vstart + 512 * 1024]
                try:
                    unpacker = msgpack.Unpacker(raw=False)
                    unpacker.feed(chunk)
                    val = unpacker.unpack()
                    if isinstance(val, dict) and "card_id" in val:
                        all_chars.append(val)
                except Exception:
                    errors += 1
                offset = idx + 1

        print(f"\nTotal hits with card_id: {len(all_chars)}, decode errors: {errors}")

        # Group by field set
        field_groups: dict[tuple, list[dict]] = {}
        for ch in all_chars:
            keys = tuple(sorted(ch.keys()))
            field_groups.setdefault(keys, []).append(ch)

        print(f"\n=== {len(field_groups)} distinct field sets ===")
        for i, (keys, chars) in enumerate(sorted(field_groups.items(), key=lambda x: -len(x[1]))):
            has_speed = "speed" in keys
            has_skill_array = "skill_array" in keys
            has_factors = "factor_id_array" in keys
            print(f"\n--- Field set {i + 1}: {len(chars)} characters, {len(keys)} fields ---")
            print(f"    has speed/stats: {has_speed}")
            print(f"    has skill_array: {has_skill_array}")
            print(f"    has factors: {has_factors}")
            print(f"    fields: {list(keys)}")

            # Show one sample
            sample = chars[0]
            print(f"    sample card_id={sample.get('card_id')}, "
                  f"trained_chara_id={sample.get('trained_chara_id')}, "
                  f"speed={sample.get('speed', 'N/A')}, "
                  f"rank_score={sample.get('rank_score')}")

        # Dedup by content
        seen = set()
        unique = []
        for ch in all_chars:
            key = (ch.get("card_id"), ch.get("register_time"), tuple(ch.get("factor_id_array", [])))
            if key not in seen:
                unique.append(ch)
                seen.add(key)

        print(f"\n=== Unique characters (after dedup): {len(unique)} ===")

        # Count by field richness
        full = [c for c in unique if "speed" in c]
        summary = [c for c in unique if "speed" not in c]
        print(f"  Full (with stats): {len(full)}")
        print(f"  Summary (no stats): {len(summary)}")

        # Save both for inspection
        with open("rental_diag.json", "w", encoding="utf-8") as f:
            json.dump({"full": full, "summary": summary, "unique_count": len(unique)}, f, indent=2, ensure_ascii=False)
        print(f"\nSaved to rental_diag.json")

        return 0
    finally:
        kernel32.CloseHandle(handle)


if __name__ == "__main__":
    sys.exit(main())
