#!/usr/bin/env python3
"""Check that an installed kf-native-helper works: it makes an image smaller and reads a PDF.

Usage: tools/check-package.py <command that starts kf-native-helper> ...
KF_PDFIUM_LIB_PATH must name the folder of PDFium, as kf-worker does when it starts the helper:
  KF_PDFIUM_LIB_PATH=$PWD/vendor/pdfium/linux-x64/lib tools/check-package.py bin/kf-native-helper
  tools/check-package.py docker run --rm -i -e KF_PDFIUM_LIB_PATH=/app/vendor/pdfium/linux-x64/lib \\
    --entrypoint /app/bin/kf-native-helper <image>

A folder that lacks a library, or has one of another platform, fails here and not at a user's.
"""
import json
import struct
import subprocess
import sys
import zlib


def png(width, height):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    rows = b"".join(b"\0" + b"\x20\x80\xc0" * width for _ in range(height))
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


def pdf(text):
    content = f"BT /F1 24 Tf 20 100 Td ({text}) Tj ET".encode()
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Contents 4 0 R "
        b"/Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> >>",
        b"<< /Length %d >>\nstream\n%s\nendstream" % (len(content), content),
    ]
    out, starts = b"%PDF-1.4\n", []
    for number, body in enumerate(objects, 1):
        starts.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (number, body)
    table = b"".join(b"%010d 00000 n \n" % start for start in starts)
    return out + b"xref\n0 5\n0000000000 65535 f \n%strailer << /Size 5 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF" % (
        table, len(out))


def ask(command, operation, params, payload):
    header = json.dumps({
        "op": operation, "params": params, "max_output_bytes": 1 << 20,
        "max_rss_bytes": 1 << 30, "orphan_timeout_ms": 30_000,
    }).encode()
    frame = struct.pack(">I", len(header)) + header + struct.pack(">I", len(payload)) + payload
    done = subprocess.run(command, input=frame, capture_output=True)
    answer = done.stdout
    if len(answer) < 4:
        sys.exit(f"kf-native-helper did not answer: {done.stderr.decode(errors='replace')}")
    size = struct.unpack(">I", answer[:4])[0]
    result = json.loads(answer[4:4 + size])
    if not result["ok"]:
        sys.exit(f"{operation} failed: {result['error']}")
    return result["meta"], answer[8 + size:]


command = sys.argv[1:] or sys.exit(__doc__)
for image_type in ("webp", "avif", "jpeg", "png"):
    meta, image = ask(command, "image_resize", {"width": 20, "height": 10, "format": image_type}, png(200, 100))
    assert (meta["width"], meta["height"]) == (20, 10) and image, meta
_, text = ask(command, "pdf_extract", {}, pdf("Hello from a PDF"))
assert b"Hello from a PDF" in text, text
print("Images and PDFs work.")
