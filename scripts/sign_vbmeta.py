#!/usr/bin/env python3
"""
Transplant an official AVB vbmeta block onto a custom recovery image for
gbl_root_canoe pseudo-relock. Matches SuperTurtleDev/gbl_root_canoe's
vbmetaport.c and haohao3001's transplanting_vbmeta.py.

Usage:
  python3 sign_vbmeta.py <stock_recovery.img | recovery.vbmeta> <custom_recovery.img> <output_signed.img>
"""
import os
import struct
import sys

AVB_FOOTER_MAGIC = b"AVBf"
AVB_FOOTER_SIZE = 64
AVB_MAGIC = b"AVB0"
AVB_HEADER_SIZE = 256


def read_avb_footer(data: bytes):
    if len(data) < AVB_FOOTER_SIZE:
        return None
    footer = data[-AVB_FOOTER_SIZE:]
    magic, major, minor, orig_size, vb_offset, vb_size = struct.unpack(">4sLLQQQ", footer[:36])
    if magic != AVB_FOOTER_MAGIC:
        return None
    return major, minor, orig_size, vb_offset, vb_size


def load_vbmeta_blob(source_path: str):
    data = open(source_path, "rb").read()
    # Case 1: raw .vbmeta blob starting with AVB0
    if len(data) >= AVB_HEADER_SIZE and data[:4] == AVB_MAGIC:
        return data, 1, 0
    # Case 2: stock partition image ending with AVBf footer
    footer = read_avb_footer(data)
    if footer is None:
        raise ValueError(f"{source_path} is neither a raw AVB0 vbmeta file nor an image with an AVBf footer")
    major, minor, _, vb_offset, vb_size = footer
    blob = data[vb_offset:vb_offset + vb_size]
    if len(blob) < AVB_HEADER_SIZE or blob[:4] != AVB_MAGIC:
        raise ValueError(f"Invalid AVB0 header at offset {vb_offset} in {source_path}")
    return blob, major, minor


def transplant(source_path: str, target_path: str, output_path: str):
    vbmeta_blob, major, minor = load_vbmeta_blob(source_path)
    alg = struct.unpack(">I", vbmeta_blob[28:32])[0]
    rollback_index = struct.unpack(">Q", vbmeta_blob[112:120])[0]
    print(f"[+] Source vbmeta: {len(vbmeta_blob)} bytes (alg={alg}, rollback_index={rollback_index})")

    target_data = open(target_path, "rb").read()
    part_size = len(target_data)
    target_footer = read_avb_footer(target_data)
    if target_footer is not None:
        _, _, orig_size, _, _ = target_footer
        print(f"[+] Target image has existing AVBf footer; pure payload size = {orig_size} bytes")
    else:
        orig_size = part_size - len(vbmeta_blob) - AVB_FOOTER_SIZE
        print(f"[+] Target image has no AVBf footer; using payload size = {orig_size} bytes")

    vb_offset = orig_size
    footer_offset = part_size - AVB_FOOTER_SIZE
    if vb_offset + len(vbmeta_blob) > footer_offset:
        raise ValueError(
            f"Insufficient partition space: payload({orig_size}) + vbmeta({len(vbmeta_blob)}) + footer({AVB_FOOTER_SIZE}) > {part_size}"
        )

    out = bytearray(part_size)
    out[:orig_size] = target_data[:orig_size]
    out[vb_offset:vb_offset + len(vbmeta_blob)] = vbmeta_blob
    footer = struct.pack(">4sLLQQQ", AVB_FOOTER_MAGIC, major, minor, orig_size, vb_offset, len(vbmeta_blob)) + b"\x00" * 28
    out[footer_offset:] = footer

    with open(output_path, "wb") as f:
        f.write(out)

    # Verify output
    verify_footer = read_avb_footer(bytes(out))
    assert verify_footer is not None, "Output AVBf footer missing"
    _, _, v_orig, v_off, v_sz = verify_footer
    assert (v_orig, v_off, v_sz) == (orig_size, vb_offset, len(vbmeta_blob))
    assert out[v_off:v_off + v_sz] == vbmeta_blob
    print(f"[+] Wrote {output_path} ({len(out)} bytes)")
    print(f"[+] Verified AVBf footer (orig={v_orig}, vbmeta_offset={v_off}, vbmeta_size={v_sz}) and AVB0 header OK")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(f"Usage: {sys.argv[0]} <stock_recovery.img | recovery.vbmeta> <custom_recovery.img> <output_signed.img>")
        sys.exit(1)
    transplant(sys.argv[1], sys.argv[2], sys.argv[3])
