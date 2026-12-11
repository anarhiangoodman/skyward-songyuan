#!/usr/bin/env python3
"""Extract a single partition (default: recovery) from an Android OTA zip's payload.bin."""
import bz2
import hashlib
import lzma
import struct
import sys
import zipfile
import zlib

# Minimal protobuf wire-format decoder (no external dependencies required)
def read_varint(buf, pos):
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7

def iter_fields(buf):
    pos = 0
    end = len(buf)
    while pos < end:
        tag, pos = read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 7
        if wire_type == 0:
            val, pos = read_varint(buf, pos)
            yield field_num, wire_type, val
        elif wire_type == 1:
            val = buf[pos:pos + 8]
            pos += 8
            yield field_num, wire_type, val
        elif wire_type == 2:
            length, pos = read_varint(buf, pos)
            val = buf[pos:pos + length]
            pos += length
            yield field_num, wire_type, val
        elif wire_type == 5:
            val = buf[pos:pos + 4]
            pos += 4
            yield field_num, wire_type, val
        else:
            raise ValueError(f"Unsupported protobuf wire type: {wire_type}")

def parse_extent(buf):
    start_block = 0
    num_blocks = 0
    for fnum, _, val in iter_fields(buf):
        if fnum == 1:
            start_block = val
        elif fnum == 2:
            num_blocks = val
    return start_block, num_blocks

def parse_operation(buf):
    op_type = 0
    data_offset = 0
    data_length = 0
    dst_extents = []
    for fnum, _, val in iter_fields(buf):
        if fnum == 1:
            op_type = val
        elif fnum == 2:
            data_offset = val
        elif fnum == 3:
            data_length = val
        elif fnum == 6:
            dst_extents.append(parse_extent(val))
    return op_type, data_offset, data_length, dst_extents

def parse_partition_update(buf):
    name = ""
    ops = []
    new_size = 0
    new_hash = b""
    for fnum, _, val in iter_fields(buf):
        if fnum == 1:
            name = val.decode("utf-8")
        elif fnum == 7:
            for pf, _, pval in iter_fields(val):
                if pf == 1:
                    new_size = pval
                elif pf == 2:
                    new_hash = pval
        elif fnum == 8:
            ops.append(parse_operation(val))
    return name, ops, new_size, new_hash

def extract_partition(zip_path, part_name, out_path):
    with zipfile.ZipFile(zip_path, "r") as zf:
        info = zf.getinfo("payload.bin")
        if info.compress_type != zipfile.ZIP_STORED:
            raise RuntimeError("payload.bin is compressed; expected ZIP_STORED")
        # Compute exact file offset of payload.bin inside the zip
        with open(zip_path, "rb") as f:
            f.seek(info.header_offset)
            lfh = f.read(30)
            sig, _, _, _, _, _, _, _, _, fname_len, extra_len = struct.unpack("<4sHHHHHIIIHH", lfh)
            assert sig == b"PK\x03\x04", "Invalid local file header"
            payload_offset = info.header_offset + 30 + fname_len + extra_len

            f.seek(payload_offset)
            magic = f.read(4)
            assert magic == b"CrAU", f"Unexpected payload magic: {magic!r}"
            version, manifest_size, meta_sig_size = struct.unpack(">QQI", f.read(20))
            assert version == 2, f"Unsupported payload version: {version}"
            manifest_bytes = f.read(manifest_size)
            data_base = payload_offset + 24 + manifest_size + meta_sig_size

            block_size = 4096
            target = None
            for fnum, _, val in iter_fields(manifest_bytes):
                if fnum == 3:
                    block_size = val
                elif fnum == 13:
                    p = parse_partition_update(val)
                    if p[0] == part_name:
                        target = p
            if target is None:
                raise RuntimeError(f"Partition {part_name!r} not found in payload.bin")

            _, ops, new_size, new_hash = target
            print(f"[+] Found {part_name}: size={new_size} bytes, block_size={block_size}, ops={len(ops)}")

            out = bytearray(new_size)
            for op_type, data_offset, data_length, dst_extents in ops:
                if op_type == 6:  # ZERO
                    data = b"\x00" * (sum(nb for _, nb in dst_extents) * block_size)
                else:
                    f.seek(data_base + data_offset)
                    raw = f.read(data_length)
                    if op_type == 0:  # REPLACE
                        data = raw
                    elif op_type == 1:  # REPLACE_BZ
                        data = bz2.decompress(raw)
                    elif op_type == 8:  # REPLACE_XZ
                        data = lzma.decompress(raw)
                    elif op_type == 14:  # ZSTD (unlikely for recovery, check if needed)
                        raise RuntimeError("ZSTD operation not supported without zstd")
                    else:
                        raise RuntimeError(f"Unsupported op_type {op_type}")

                pos = 0
                for start_block, num_blocks in dst_extents:
                    chunk_len = num_blocks * block_size
                    dst_off = start_block * block_size
                    end_off = min(dst_off + chunk_len, new_size)
                    copy_len = end_off - dst_off
                    out[dst_off:end_off] = data[pos:pos + copy_len]
                    pos += chunk_len

            digest = hashlib.sha256(out).digest()
            if new_hash and digest != new_hash:
                raise RuntimeError(f"SHA-256 mismatch: got {digest.hex()}, expected {new_hash.hex()}")
            with open(out_path, "wb") as out_f:
                out_f.write(out)
            print(f"[+] Extracted {out_path} ({len(out)} bytes), SHA-256={digest.hex()} (verified)")

if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(f"Usage: {sys.argv[0]} <ota.zip> <partition> <out.img>")
        sys.exit(1)
    extract_partition(sys.argv[1], sys.argv[2], sys.argv[3])
