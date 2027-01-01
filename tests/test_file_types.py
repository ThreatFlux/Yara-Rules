#!/usr/bin/env python3
"""Check the private file-type rules against real sample files.

Each sample is built here with the standard library, scanned with the `yara`
command, and compared with the expected result. Set YARA to use another binary.
"""

import gzip
import io
import os
import re
import shlex
import struct
import subprocess
import sys
import tarfile
import tempfile
import zlib
from pathlib import Path

if sys.version_info < (3, 8):
    sys.exit("The file-type tests need Python 3.8 or later.")

SRC = Path(__file__).resolve().parent.parent / "src"
YARA = shlex.split(os.environ.get("YARA", "")) or ["yara"]


def pdf_object(number, body, eol):
    return eol.join([b"%d 0 obj" % number, body, b""])


def xref_stream_object(offsets, sections, eol, level=-1):
    """Object 4, a cross-reference stream with a row for each number up to the highest one."""
    rows = b"".join(
        struct.pack(">BIB", number in offsets, offsets.get(number, 0), 0)
        for number in range(max(offsets) + 1)
    )
    size = 9997 + 2 * sections if sections else max(offsets) + 1
    rows = zlib.compress(rows + struct.pack(">BIB", 0, 0, 0) * sections, level)
    dictionary = (
        b"<< /Type /XRef /Size %d /W [1 4 1] /Root 1 0 R /Filter /FlateDecode /Length %d >>"
        % (size, len(rows))
    )
    return pdf_object(4, eol.join([dictionary, b"stream", rows, b"endstream", b"endobj"]), eol)


def xref_table(offsets, xref_stream_key, eol):
    """A cross-reference table with its trailer. Each entry has 20 bytes with its line end."""
    data = eol.join([b"xref", b"0 %d" % (max(offsets) + 1), b""])
    for number in range(max(offsets) + 1):
        entry = b"%010d 00000 n" % offsets[number] if number in offsets else b"0000000000 65535 f"
        data += entry + eol.rjust(2)
    trailer = b"<< /Size %d /Root 1 0 R %s>>" % (max(offsets) + 1, xref_stream_key)
    return data + eol.join([b"trailer", trailer, b""])


def page_objects(actions, eol):
    bodies = [
        b"<< /Type /Catalog /Pages 2 0 R " + actions + b">>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 72 72] >>",
    ]
    return [body + eol + b"endobj" for body in bodies]


def pdf(
    actions=b"",
    version=b"1.4",
    xref_stream=False,
    padding=0,
    hybrid=False,
    eol=b"\n",
    before=(),
    after=(),
    sections=0,
    unlisted=(),
):
    """A one-page PDF, with a cross-reference table, a stream (PDF 1.5+) or both.

    Each line ends with eol. The objects in before and after stand around the stream object, which
    has the number 4, and take the next numbers. The stream has rows for as many more sections, for which it needs
    the list of xref_index(). The objects with the unlisted numbers have no row with their offset.
    """
    data = eol.join([b"%PDF-" + version, b"%" + b"x" * padding, b""])
    has_stream = xref_stream or hybrid
    numbers = [1, 2, 3, *range(4 + has_stream, 4 + has_stream + len(before) + len(after))]
    bodies = [*page_objects(actions, eol), *before, *after]
    objects = [(number, pdf_object(number, body, eol)) for number, body in zip(numbers, bodies)]
    others = objects[3 + len(before) :]
    offsets = {}
    for number, other in objects[: 3 + len(before)]:
        offsets[number] = len(data)
        data += other
    start, stream = len(data), b""
    # The first round finds the length of the stream, the second one the offsets behind it. That
    # length would depend on the offsets with compression.
    for _ in range(2):
        end = start + len(stream)
        for number, other in others:
            offsets[number] = end
            end += len(other)
        listed = {number: offsets[number] for number in offsets if number not in unlisted}
        if has_stream:
            listed[4] = start
            stream = xref_stream_object(listed, sections, eol, 0 if after else -1)
    data += stream + b"".join(other for _, other in others)
    if not xref_stream:
        data += xref_table(listed, b"/XRefStm %d " % start if hybrid else b"", eol)
        start = end
    return data + eol.join([b"startxref", b"%d" % start, b"%%EOF", b""])


def xref_index(sections):
    """The object numbers in the stream of pdf(): 0 to 4, and a free one in each section."""
    numbers = b"".join(b" %d 1" % (9998 + 2 * number) for number in range(sections))
    return b"/Index [0 5" + numbers + b"]"


def objects_of(data):
    """The numbers and offsets of the objects outside comments, strings and stream data."""
    tokens = re.finditer(
        rb"%[^\r\n]*|\((?:\\.|[^()\\]|\((?:\\.|[^()\\])*\))*\)"
        rb"|\bstream[\r\n].*?endstream|\b([0-9]+) 0 obj\b",
        data,
        re.DOTALL,
    )
    return sorted((int(token.group(1)), token.start()) for token in tokens if token.group(1))


def table_rows(data):
    """The size in the last trailer, and the numbers and offsets in the tables of a file.

    The size is 0 if the tables do not have as many rows.
    """
    size = re.search(rb"/Size ([0-9]+)", data[data.rindex(b"trailer") :]).group(1)
    entries = re.findall(rb"([0-9]{10}) [0-9]{5} ([nf])", data)
    rows = [(number, int(row[0])) for number, row in enumerate(entries) if row[1] == b"n"]
    return int(size) if int(size) == len(rows) + 1 else 0, rows


def stream_rows(data):
    """The size, and the numbers and offsets in the cross-reference stream that data starts with.

    The size is 0 if the stream does not have the rows that it declares.
    """
    end = re.search(rb"x[\x01\x9c]", data).start()
    size = int(re.search(rb"/Size ([0-9]+)", data[:end]).group(1))
    index = re.search(rb"/Index \[([0-9 ]+)\]", data[:end])
    limits = [int(number) for number in index.group(1).split()] if index else [0, size]
    numbers = [
        number
        for first, count in zip(limits[::2], limits[1::2])
        for number in range(first, first + count)
    ]
    rows = zlib.decompressobj().decompress(data[end:])
    if len(rows) != 6 * len(numbers) or max(numbers) + 1 != size:
        return 0, []
    entries = zip(numbers, struct.iter_unpack(">BIB", rows))
    return size, [(number, offset) for number, (kind, offset, _) in entries if kind]


def is_consistent(data):
    """Whether the last pointer leads to a table or stream that lists exactly the objects.

    That holds for both in a hybrid file. Each object has one number and a row with its offset.
    """
    objects = objects_of(data)
    pointers = re.findall(rb"startxref(?:[\s\x00]|%[^\r\n]*[\r\n])+([0-9]+)", data)
    start = int(pointers[-1])
    found = []
    if data.startswith(b"xref", start):
        found.append(table_rows(data))
        hybrid = re.search(rb"/XRefStm ([0-9]+)", data)
        start = int(hybrid.group(1)) if hybrid else None
    if start is not None:
        if not data.startswith(b"4 0 obj", start):
            return False
        found.append(stream_rows(data[start:]))
    numbers = [number for number, _ in objects]
    return numbers == list(range(1, len(objects) + 1)) and all(
        size > len(objects) and rows == objects for size, rows in found
    )


def updated_pdf():
    """A PDF with an appended update: a second table that links back to the first."""
    data = pdf()
    return data + (
        b"xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 4 /Root 1 0 R /Prev %d >>\n"
        b"startxref\n%d\n%%%%EOF\n" % (data.index(b"xref\n"), len(data))
    )


def tar(tar_format):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tar_format) as archive:
        info = tarfile.TarInfo("hello.txt")
        info.size = 5
        archive.addfile(info, io.BytesIO(b"hello"))
    return buffer.getvalue()


def tiff(order):
    """A 1x1 8-bit grey image; order is '<' (II) or '>' (MM)."""
    tags = [(256, 1), (257, 1), (258, 8), (259, 1), (262, 1), (273, 8), (278, 1), (279, 1)]
    data = (b"II" if order == "<" else b"MM") + struct.pack(order + "HI", 42, 10)
    data += b"\x7f\x00" + struct.pack(order + "H", len(tags))
    for tag, value in tags:
        data += struct.pack(order + "HHIHH", tag, 3, 1, value, 0)
    return data + struct.pack(order + "I", 0)


# The bit depths that each PNG colour type allows
PNG_FORMATS = [
    *((depth, 0) for depth in (1, 2, 4, 8, 16)),
    *((depth, 3) for depth in (1, 2, 4, 8)),
    *((depth, colour) for colour in (2, 4, 6) for depth in (8, 16)),
]


def png_chunk(kind, body):
    crc = zlib.crc32(kind + body)
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", crc)


def png(depth=8, colour=2, filter_method=0, size=1, extra=b"", image=True, palette=None):
    """A black square image, size pixels wide; extra chunks go before its data."""
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(colour, 1)
    row = b"\x00" * (1 + (size * depth * channels + 7) // 8) * size
    data = b"\x89PNG\r\n\x1a\n"
    data += png_chunk(
        b"IHDR", struct.pack(">IIBBBBB", size, size, depth, colour, 0, filter_method, 0)
    )
    if palette is None and colour == 3:
        palette = b"\x00\x00\x00"
    if palette is not None:
        data += png_chunk(b"PLTE", palette)
    data += extra
    if image:
        data += png_chunk(b"IDAT", zlib.compress(row))
    return data + png_chunk(b"IEND", b"")


def indexed_png(extra, image=True, depth=8):
    """An image with indexed colours that has only the palettes in the extra chunks."""
    data = png(depth=depth, colour=3, extra=extra, image=image)
    # Without the palette that png() puts behind the header
    return data[:33] + data[48:]


TITLE = png_chunk(b"tEXt", b"Title\x00x")
# The start of a palette, or a whole one, that is only part of the data of another chunk
FALSE_PALETTES = {
    "a private chunk": png_chunk(b"prVt", b"\x00\x00\x00\x00PLTE"),
    "private data with colours": png_chunk(b"prVt", b"x" + png_chunk(b"PLTE", bytes(3))),
    "a text": png_chunk(b"tEXt", b"Title\x00PLTE"),
}


PALETTE = png_chunk(b"PLTE", bytes(3))
PRIVATE_IMAGE = png_chunk(b"prVt", png(colour=3))
EMPTY_IMAGE = png_chunk(b"IDAT", b"")
# The start of image data and more than seven chunks behind it, all in the data of one chunk
HIDDEN_IMAGE = png_chunk(b"prVt", EMPTY_IMAGE + TITLE * 8)


def behind_image(data, chunk):
    """Add a chunk before the last one."""
    return data[:-12] + chunk + data[-12:]


def png_with_decoys(decoys, place):
    """Build an image behind nine or more chunks, with another chunk at one of three places."""
    titles = png_chunk(b"tEXt", b"Title\x00x") * 9
    if place == "before":
        return png(extra=decoys + titles)
    if place == "between the image and":
        return png(extra=titles + decoys)
    end = png_chunk(b"IEND", b"")
    return png(extra=titles)[: -len(end)] + decoys + end


def ico(kind=1, size=1, count=1):
    """An icon (kind 1) or cursor (kind 2); a size byte of 0 means 256."""
    image = png(size=size)
    # One plane with 32 bits per pixel, or the hotspot of a cursor
    details = (1, 32) if kind == 1 else (0, 0)
    data = struct.pack("<HHH", 0, kind, count)
    for _ in range(count):
        data += struct.pack(
            "<BBBBHHII", size % 256, size % 256, 0, 0, *details, len(image), 6 + 16 * count
        )
    return data + image


def bitmap_icon(*palettes):
    """An icon with an image of one pixel for each (colours, bits per pixel)."""
    entries, images = b"", b""
    for colours, bits in palettes:
        # The height counts the mask too. One row of colours and one of the mask, 4 bytes each.
        image = struct.pack("<IiiHHIIiiII", 40, 1, 2, 1, bits, 0, 8, 0, 0, colours, 0)
        image += bytes(4 * colours + 8)
        offset = 6 + 16 * len(palettes) + len(images)
        entries += struct.pack("<BBBBHHII", 1, 1, colours, 0, 1, bits, len(image), offset)
        images += image
    return struct.pack("<HHH", 0, 1, len(palettes)) + entries + images


def seven_zip():
    """The 32-byte signature header of an archive without files."""
    start_header = struct.pack("<QQI", 0, 0, 0)
    crc = struct.pack("<I", zlib.crc32(start_header))
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + crc + start_header


def patch(data, offset, replacement):
    return data[:offset] + replacement + data[offset + len(replacement) :]


def cut(data, start, end):
    """Remove the bytes from the last start marker up to the end marker after it."""
    first = data.rindex(start)
    return data[:first] + data[data.index(end, first) :]


GZIP = gzip.compress(b"hello", mtime=0)
EMPTY_GZIP = gzip.compress(b"", mtime=0)
FILLER = bytes([0x20]) * 64


def gzip_fields(flags, content=EMPTY_GZIP[10:], name=b"a", comment=b"a comment"):
    """A gzip file with the optional header fields that flags asks for."""
    data = EMPTY_GZIP[:3] + bytes([flags]) + bytes(5) + b"\x03"
    if flags & 4:
        data += struct.pack("<H", 6) + b"AB\x02\x00\x00\x00"
    if flags & 8:
        data += name + b"\x00"
    if flags & 16:
        data += comment + b"\x00"
    if flags & 2:
        data += struct.pack("<H", zlib.crc32(data) & 0xFFFF)
    return data + content


def large_image(size):
    """An image data chunk of that many MiB, which is not a complete image."""
    return png_chunk(b"IDAT", b"\x78\x01" + bytes((size << 20) - 2))


OTHER_STREAM = b"<< /Length 1 >>\nstream\nx\nendstream\nendobj"
# For damaged files, which do not list it
UNLISTED_STREAM = pdf_object(5, OTHER_STREAM, b"\n")

LAUNCH = b"/OpenAction << /S /Launch /Win << /F (cmd.exe) >> >> "

# rule file, rule name, samples that must match, samples that must not match
CASES = [
    (
        "private/documents/pdf.yar",
        "PDF_Structure",
        {
            "1.4": pdf(),
            "1.4, other objects behind the page": pdf(after=[OTHER_STREAM] * 4),
            "2.0": pdf(version=b"2.0"),
            "1.7 with an xref stream": pdf(version=b"1.7", xref_stream=True),
            "1.5 hybrid, with a table and a stream": pdf(version=b"1.5", hybrid=True),
            "CR line ends": pdf(eol=b"\r"),
            "CRLF line ends": pdf(eol=b"\r\n"),
            "1.5 hybrid, CRLF line ends": pdf(version=b"1.5", hybrid=True, eol=b"\r\n"),
            "spaces before trailer and startxref": pdf()
            .replace(b"trailer\n", b" \t trailer\n")
            .replace(b"startxref\n", b"  startxref\n"),
            "trailer after a comment": pdf().replace(b"trailer\n", b"% trailer <<\ntrailer\n"),
            "comment after trailer": pdf().replace(b"trailer\n", b"trailer\n% a comment\n"),
            "comments after xref and startxref": pdf()
            .replace(b"\nxref\n", b"\nxref % table\n")
            .replace(b"startxref\n", b"startxref % offset\n"),
            "long comments around the final pointer": pdf()
            .replace(b"startxref\n", b"startxref %" + b"-" * 80 + b"\n")
            .replace(b"\n%%EOF", b"\n%" + b"-" * 80 + b"\n%%EOF"),
            "NUL as white space": pdf()
            .replace(b"trailer\n", b"trailer\x00")
            .replace(b"\nxref\n", b"\nxref\x00\n")
            .replace(b"startxref\n", b"startxref\x00\n")
            .replace(b"\n%%EOF", b"\x00\n%%EOF"),
            "xref stream, NUL in the type": pdf(version=b"1.7", xref_stream=True).replace(
                b"/Type /XRef", b"/Type\x00/XRef"
            ),
            "xref stream, CR line ends": pdf(version=b"1.7", xref_stream=True, eol=b"\r"),
            "xref stream, CRLF line ends": pdf(version=b"1.7", xref_stream=True, eol=b"\r\n"),
            "xref stream with its type in the object before it": pdf(
                version=b"1.7",
                xref_stream=True,
                before=[b"<< /X << /Type /XRef >> >> endobj"],
            ),
            "xref stream, comment in the type": pdf(version=b"1.7", xref_stream=True).replace(
                b"/Type /XRef", b"/Type % stream\n/XRef"
            ),
            "xref stream, another name right after the type": pdf(
                version=b"1.7", xref_stream=True
            ).replace(b"/Type /XRef /Size", b"/Type/XRef/Size"),
            "xref stream, percent signs in the strings before the type": pdf(
                version=b"1.7", xref_stream=True
            ).replace(b"<< /Type /XRef", b"<< /ID [(100% \\) (a)) (%b\n%c)] /Type /XRef"),
            "xref stream, nested values after the type": pdf(
                version=b"1.7", xref_stream=True
            ).replace(
                b"/Type /XRef",
                b"/Type /XRef /ID [<00ff> (a>>\\) (b))] /DecodeParms << /Columns 6 /X << >> >> % >>\n",
            ),
            "xref stream, comment before the data": pdf(version=b"1.7", xref_stream=True).replace(
                b">>\nstream\n", b">> % data\n stream\r\n"
            ),
            **{
                f"xref stream, {count} sections {place} the type": pdf(
                    version=b"1.7", xref_stream=True, sections=count
                ).replace(b"/Type /XRef", entries % xref_index(count))
                for count in (0, 1, 10, 40, 50, 60, 100, 500, 1900)
                for place, entries in [
                    ("behind", b"/Type /XRef /ID [(a) (b)] %b"),
                    ("before", b"%b /ID [(a) (b)] /Type /XRef"),
                    ("on a line before", b"%b /ID [(a) (b)] %% c\n /Type /XRef"),
                ]
            },
            **{
                f"xref stream with {name}, {count} sections": pdf(
                    version=b"1.7", xref_stream=True, sections=count
                ).replace(b"/Type /XRef", entry + b" " + xref_index(count))
                for count in (0, 60, 1900)
                for name, entry in [
                    ("another dictionary before the type", b"/A << /Type /B >> /Type /XRef"),
                    ("another dictionary behind the type", b"/Type /XRef /A <</Type /B>>"),
                    ("dictionaries on both sides", b"/A <</B <</C 1>>>>/Type/XRef/D<</E 1>>"),
                    ("a dictionary in another one on lines", b"/A\n<<\n/B <<\n>>\n>>\n/Type /XRef"),
                    ("hexadecimal strings", b"/ID [<3E3E> <3C>] /Type /XRef/A<3e>"),
                    ("brackets in a string", b"/A (>> <<) /Type /XRef /B (<)"),
                    ("brackets in a comment", b"/A 1 % >> <\n/Type /XRef % <<\n"),
                    ("a list of dictionaries", b"/A [<< /B 1 >> << /B 2 >>] /Type /XRef"),
                    ("the type in a list and its own", b"/A [/Type /XRef]\n/Type /XRef"),
                    ("the type in a list behind its own", b"/Type /XRef /A[/Type /XRef]"),
                    ("lists in lists", b"/A [1 [2 [3] (]) <5D>]]/Type /XRef/B [[] []]"),
                ]
            },
            **{
                f"xref stream, {count} more bytes in the dictionary": pdf(
                    version=b"1.7", xref_stream=True
                ).replace(b"/Type /XRef", b"/Type /XRef /X (" + b"x" * count + b")")
                for count in range(16)
            },
            **{
                f"xref stream, before {name}": pdf(version=b"1.7", xref_stream=True, after=objects)
                for name, objects in [
                    ("another stream", [OTHER_STREAM]),
                    ("500 other streams", [OTHER_STREAM] * 500),
                    ("a title with its type", [b"<< /Title (a\n/Type /XRef\n) >>\nendobj"]),
                ]
            },
            "1.5 hybrid, other objects around the stream": pdf(
                version=b"1.5", hybrid=True, before=[OTHER_STREAM], after=[OTHER_STREAM] * 2
            ),
            **{
                f"xref stream with {name}": pdf(version=b"1.7", xref_stream=True).replace(old, new)
                for name, old, new in [
                    ("endobj in a comment", b"/XRef /Size", b"/XRef % endobj\n/Size"),
                    (
                        "an arrow and endobj in a comment",
                        b"/XRef /Size",
                        b"/XRef % -> endobj\n/Size",
                    ),
                    *(
                        (f"a comment with {text}", b"/XRef /Size", b"/XRef\n%% %b\n/Size" % words)
                        for text, words in [
                            ("a header", b"%PDF-1.4"),
                            ("the end of a dictionary", b"<< /A 1 >> endobj"),
                            ("the end of a stream", b"stream endstream endobj"),
                            ("the end of a stream after a letter", b"xendstream endobj"),
                            ("that and a comment", b"xendstream endobj % 5 0 obj\n%\n% x"),
                            ("that and another object", b"xendstream endobj 5 0 obj"),
                            ("a whole dictionary", b"/Type /XRef >> endobj"),
                        ]
                    ),
                    ("spaces before endstream", b"endstream\n", b"  endstream\n"),
                    ("endstream behind the data", b"\nendstream\n", b"endstream\n"),
                    (
                        "endstream behind the data, comment before the pointer",
                        b"\nendstream\nendobj\n",
                        b"endstream\nendobj % end\n%\n\x00",
                    ),
                    *(
                        (
                            f"{text} in a string",
                            b"/XRef /Size",
                            b"/XRef\n/X (%b) /Size" % text.encode(),
                        )
                        for text in (
                            "endobj",
                            ">> endobj",
                            "endstream endobj",
                            "xendstream endobj",
                            "/Type /XRef >> endobj",
                        )
                    ),
                    *(
                        (
                            f"{name} on a line of a string",
                            b"/XRef /Size",
                            b"/XRef /Note (one\n%b\ntwo) /Size" % text,
                        )
                        for name, text in [
                            ("endobj", b"endobj"),
                            ("endstream endobj", b"endstream endobj"),
                            ("endstream and endobj", b"endstream\nendobj"),
                            ("a dictionary and endobj", b"<< /A 1 >>\nendobj"),
                            ("an empty stream", b"<< /A 1 >>\nstream\nendstream"),
                            ("an empty stream with its end", b">>\nstream\n\nendstream\nendobj"),
                        ]
                    ),
                    ("a comment behind its data", b"endstream\n", b"endstream % end\n"),
                    ("endobj on the line of endstream", b"endstream\nendobj", b"endstream endobj"),
                    ("CR LF line ends", b"endstream\nendobj\n", b"endstream\r\nendobj\r\n"),
                ]
            },
            "xref stream with the next object on the line of endobj": pdf(
                version=b"1.7", xref_stream=True, after=[b"1 endobj"]
            ).replace(b"endobj\n5 0 obj\n1", b"endobj 5 0 obj 1"),
            "updated, two tables and pointers": updated_pdf(),
        },
        {
            "no cross-reference table": cut(pdf(), b"\nxref\n", b"\ntrailer"),
            "table without entries": cut(pdf(), b"0000000000 65535 f", b"trailer"),
            "no table, but the word xref": cut(
                pdf(b"/T (an xref 1 trailer) "), b"\nxref\n", b"\ntrailer"
            ),
            **{
                f"{token.decode()} only in a comment, {name}": pdf().replace(
                    b"\n" + token, before + token
                )
                for token in (b"xref", b"trailer", b"startxref")
                for name, before in [
                    ("at the line start", b"\n%"),
                    ("after a space", b"\n% "),
                    ("after other text", b"\n%% the old "),
                    ("CR line end", b"\r%"),
                ]
            },
            "xref stream type only in a comment": pdf(version=b"1.7", xref_stream=True).replace(
                b"<< /Type /XRef", b"<< % /Type /XRef\n"
            ),
            **{
                f"xref stream type only on a line of a string, {name}": pdf(
                    version=b"1.7", xref_stream=True
                ).replace(b"/Type /XRef", b"/Note (" + text + b")")
                for name, text in [
                    ("text behind it", b"one\n/Type /XRef\ntwo"),
                    ("at its end", b"one\n/Type /XRef"),
                    ("another string behind it", b"one\n/Type /XRef\n(two) three"),
                    ("a string before it", b"(one)\n/Type /XRef /X (\\)) three"),
                    ("a comment behind it", b"one\n/Type /XRef\n% two\n"),
                ]
            },
            **{
                f"xref stream type only in {name}, {count} sections {place} it": pdf(
                    version=b"1.7", xref_stream=True, sections=count
                ).replace(b"/Type /XRef", entries % xref_index(count))
                for count in (1, 60, 1900)
                for name, text in [
                    ("a string", b"/Note (/Type /XRef)"),
                    ("a comment", b"%% /Type /XRef\n"),
                    ("a line of a string", b"/Note (one\n/Type /XRef\ntwo)"),
                ]
                for place, entries in [("behind", text + b" %b"), ("before", b"%b " + text)]
            },
            **{
                f"xref stream type in a comment {place} {count} sections": pdf(
                    version=b"1.7", xref_stream=True, sections=count
                ).replace(b"/Type /XRef", entries % xref_index(count))
                for count in (0, 1, 10, 40, 50, 60, 100, 500, 1900)
                for place, entries in [
                    ("behind", b"%% %b /Type /XRef\n"),
                    ("before", b"/X 1 %% /Type /XRef %b\n"),
                ]
            },
            **{
                f"xref stream type and {count} sections in {name}, {place} real ones": pdf(
                    version=b"1.7", xref_stream=True, sections=count
                ).replace(
                    b"/Type /XRef",
                    entries.replace(b"LIST", xref_index(count)),
                )
                for count in (1, 60, 1900)
                for name, text in [
                    ("a string", b"/Note (/Type /XRef LIST)"),
                    ("a string, list first", b"/Note (LIST /Type /XRef)"),
                    ("a line of a string", b"/Note (\n/Type /XRef LIST)"),
                    ("a line of a string, list first", b"/Note (\nLIST /Type /XRef\n)"),
                    ("a comment", b"% /Type /XRef LIST\n"),
                    ("a comment, list first", b"% LIST /Type /XRef\n"),
                    ("a comment with brackets", b"% (1) LIST /Type /XRef\n"),
                ]
                for place, entries in [
                    ("without", text),
                    ("behind", b"LIST " + text),
                    ("before", text + b" LIST"),
                ]
            },
            **{
                f"xref stream type only in {name}, with {count} sections": pdf(
                    version=b"1.7", xref_stream=True, sections=count
                ).replace(b"/Type /XRef", b"%b %b" % (entry, xref_index(count)))
                for count in (0, 60, 1900)
                for name, entry in [
                    ("another dictionary", b"/Metadata << /Type /XRef >>"),
                    ("another dictionary on lines", b"/Metadata\n<<\n/Type /XRef\n>>\n"),
                    ("another dictionary with entries", b"/A << /B (b) /Type /XRef /C <3E> >>"),
                    ("a dictionary in another one", b"/A << /B <<\n/Type /XRef\n>> /C 1 >>"),
                    ("a list of dictionaries", b"/A [<< /Type /B >> << /Type /XRef >>]"),
                    ("a list", b"/A [/Type /XRef]"),
                    ("a list on lines", b"/A\n[\n/Type /XRef\n]\n"),
                    ("a list in a list", b"/A [1 [/B (]) /Type /XRef 2] 3]"),
                    ("a list in a dictionary", b"/A << /B [\n/Type /XRef\n] >>"),
                ]
            },
            "another type that starts like that of an xref stream": pdf(
                version=b"1.7", xref_stream=True
            ).replace(b"/Type /XRef", b"/ID [(50%)] /Type /XRef-Old"),
            "xref stream type in a comment with a bracket": pdf(
                version=b"1.7", xref_stream=True
            ).replace(b"<< /Type /XRef", b"<< /ID [(a) (b)] % (old) /Type /XRef\n"),
            "no trailer": cut(pdf(), b"trailer", b"startxref"),
            "trailer dictionary only in a comment": pdf().replace(b"trailer\n<<", b"trailer\n%<<"),
            "table, no final pointer": cut(pdf(), b"startxref", b"%%EOF"),
            "xref stream, no final pointer": cut(
                pdf(version=b"1.7", xref_stream=True), b"startxref", b"%%EOF"
            ),
            "xref stream dictionary without its stream": cut(
                pdf(version=b"1.7", xref_stream=True), b"stream\nx", b"endobj\nstartxref"
            ),
            "xref stream dictionary without its stream, before another stream": cut(
                pdf(version=b"1.7", xref_stream=True), b"stream\nx", b"endobj\nstartxref"
            ).replace(b"startxref", UNLISTED_STREAM + b"startxref"),
            "xref stream data only in a comment": cut(
                pdf(version=b"1.7", xref_stream=True), b"stream\nx", b"endobj\nstartxref"
            ).replace(b"endobj\nstartxref", b"% stream\n% endstream\nendobj\nstartxref"),
            **{
                f"xref stream without data, {name}": cut(
                    pdf(version=b"1.7", xref_stream=True, eol=eol), start, eol + b"endstream"
                )
                for name, eol, start in [
                    ("one LF between the markers", b"\n", b"\nx\x9c"),
                    ("two LFs between the markers", b"\n", b"x\x9c"),
                    ("one CRLF between the markers", b"\r\n", b"\r\nx\x9c"),
                    ("two CRLFs between the markers", b"\r\n", b"x\x9c"),
                ]
            },
            "xref stream without data, but with some in a string": cut(
                pdf(version=b"1.7", xref_stream=True), b"x\x9c", b"\nendstream"
            ).replace(b"/Root 1 0 R", b"/Root 1 0 R /ID [(>>\nstream\nx)]"),
            "xref stream without data, comments around it": cut(
                pdf(version=b"1.7", xref_stream=True), b"\nx\x9c", b"\nendstream"
            )
            .replace(b"stream\nendstream", b"% data\nstream\nendstream % end")
            .replace(b"endobj\nstartxref", b"endobj % end\n\nstartxref"),
            "xref stream without an end": pdf(version=b"1.7", xref_stream=True).replace(
                b"endstream\n", b""
            ),
            "xref stream whose data ends only in a comment": pdf(version=b"1.7", xref_stream=True)
            .replace(b"endstream\n", b"")
            .replace(b"/XRef /Size", b"/XRef % xendstream endobj\n/Size"),
            **{
                f"xref dictionary on one line{name}, before another stream": cut(
                    pdf(version=b"1.7", xref_stream=True), b"\nstream\nx", b"endobj\nstartxref"
                )
                .replace(b"/Type /XRef", b"/Type /XRef" + key)
                .replace(b"startxref", UNLISTED_STREAM + b"startxref")
                for name, key in [
                    ("", b""),
                    (" with a string", b" /ID [(x)]"),
                    (" with brackets in a string", b" /ID [(\\(x \\) (y))]"),
                ]
            },
            "xref dictionary on one line with a comment, before another stream": cut(
                pdf(version=b"1.7", xref_stream=True), b"\nstream\nx", b"endobj\nstartxref"
            ).replace(b"endobj\nstartxref", b"endobj % end\n" + UNLISTED_STREAM + b"startxref"),
            **{
                f"xref stream without an end, {name}": pdf(version=b"1.7", xref_stream=True)
                .replace(b"endstream\n", b"")
                .replace(b"4 0 obj\n<<", b"4 0 obj\n<<" + comment)
                .replace(b"startxref", UNLISTED_STREAM + b"startxref")
                for name, comment in [
                    ("before another stream", b""),
                    ("with the word in a comment", b"\n/Type /XRef % endstream\n"),
                ]
            },
            "updated, only the old pointer": cut(updated_pdf(), b"startxref", b"%%EOF"),
            "no decimal point in the version": pdf(version=b"1x4"),
            "version is not a number": pdf(version=b"a.4"),
            "pointer, but another %%EOF at the end": pdf() + FILLER + b"\n%%EOF\n",
            "header not at the start": b"\n" + pdf(),
            "cut off before the trailer": pdf()[:-60],
        },
    ),
    (
        "malware/documents/command_shell_pdf.yar",
        "DETECT_CommandShell_PDF_Execution",
        {
            "launches cmd.exe": pdf(LAUNCH, padding=1024),
            "launches cmd.exe, xref stream": pdf(LAUNCH, b"1.7", True, 1024),
        },
        {
            "PDF without an action": pdf(padding=1024),
            "same strings, not a PDF": b"x" + pdf(LAUNCH, padding=1024),
        },
    ),
    (
        "private/archives/tar.yar",
        "TAR_Structure",
        {
            "ustar": tar(tarfile.USTAR_FORMAT),
            "GNU": tar(tarfile.GNU_FORMAT),
            "pax": tar(tarfile.PAX_FORMAT),
        },
        {
            "no magic": patch(tar(tarfile.USTAR_FORMAT), 257, bytes(8)),
            "damaged byte after ustar": patch(tar(tarfile.USTAR_FORMAT), 262, b"x"),
            "damaged byte after ustar, GNU": patch(tar(tarfile.GNU_FORMAT), 262, b"x"),
            "GNU version after a POSIX magic": patch(tar(tarfile.USTAR_FORMAT), 263, b" \x00"),
            "unknown version": patch(tar(tarfile.USTAR_FORMAT), 263, b"99"),
            "zero blocks": bytes(1024),
        },
    ),
    (
        "private/images/tiff.yar",
        "TIFF_Structure",
        {"little-endian": tiff("<"), "big-endian": tiff(">")},
        {
            "II with a big-endian 42": patch(tiff("<"), 2, b"\x00\x2a"),
            "MM with a little-endian 42": patch(tiff(">"), 2, b"\x2a\x00"),
            "directory outside the file": tiff("<")[:10],
            "no next-directory offset, little-endian": tiff("<")[:-4],
            "no next-directory offset, big-endian": tiff(">")[:-4],
            "last entry cut off, little-endian": tiff("<")[:-5],
            "last entry cut off, big-endian": tiff(">")[:-5],
        },
    ),
    (
        "private/images/ico.yar",
        "ICO_Structure",
        {
            "icon": ico(),
            "cursor": ico(kind=2),
            "256x256 icon": ico(size=256),
            "three images": ico(count=3),
            "image with 64 colours": bitmap_icon((64, 8)),
            "images with 64 and 16 colours": bitmap_icon((64, 8), (16, 4)),
            "images with 16 and 255 colours": bitmap_icon((16, 4), (255, 8)),
        },
        {
            "big-endian type": patch(ico(), 2, b"\x00\x01"),
            "unknown type": ico(kind=3),
            "no images": ico(count=0),
            "image outside the file": ico()[:22],
            "image cut off by one byte": ico()[:-1],
            "image inside the header": patch(ico(), 18, struct.pack("<I", 4)),
            "image starts one byte before the end of the directory": patch(
                ico(), 18, struct.pack("<I", 21)
            ),
            "second of three images inside the directory": patch(
                ico(count=3), 18 + 16, struct.pack("<I", 22)
            ),
            "images with 64 and 16 colours, cut off by one byte": bitmap_icon((64, 8), (16, 4))[
                :-1
            ],
            "one of three images outside the file": patch(
                ico(count=3), 18 + 16, struct.pack("<I", 1 << 20)
            ),
        },
    ),
    (
        "private/archives/7zip.yar",
        "SevenZ_Structure",
        {"empty archive": seven_zip()},
        {
            "only the signature": seven_zip()[:6],
            "header cut off by one byte": seven_zip()[:-1],
            "wrong signature": patch(seven_zip(), 5, b"\x1d"),
            "signature not at the start": b"\x00" + seven_zip(),
        },
    ),
    (
        "private/images/png.yar",
        "PNG_Structure",
        {
            **{
                f"depth {depth}, colour type {colour}": png(depth, colour)
                for depth, colour in PNG_FORMATS
            },
            "palette with 256 colours": png(colour=3, palette=bytes(768)),
            "palette, then nine text chunks": png(
                colour=3, extra=png_chunk(b"tEXt", b"Title\x00x") * 9
            ),
            **{
                f"depth {depth} with {2 ** depth} colours, {count} text chunks": indexed_png(
                    TITLE * count + png_chunk(b"PLTE", bytes(3 * 2**depth)), depth=depth
                )
                for depth in (1, 2, 4, 8)
                for count in (0, 9)
            },
            "truecolour with a palette": png(palette=bytes(6)),
            **{
                f"indexed colours, {count} text chunks, {name} and {more} more chunks in "
                f"private data, {between} text chunks, then the palette": indexed_png(
                    TITLE * count
                    + png_chunk(b"prVt", png_chunk(b"IDAT", data) + TITLE * more)
                    + TITLE * between
                    + PALETTE
                )
                for count in (0, 6, 7, 9, 20)
                for between in (0, 1, 9)
                for name, more, data in (
                    ("empty image chunk", 0, b""),
                    ("empty image chunk", 1, b""),
                    ("empty image chunk", 5, b""),
                    ("empty image chunk", 7, b""),
                    ("empty image chunk", 30, b""),
                    ("image chunk", 1, b"x\x9c"),
                )
            },
            **{
                f"indexed colours, palette behind {count} text chunks, then {name}": behind_image(
                    indexed_png(TITLE * count + PALETTE), data
                )
                for count in (0, 1, 5, 6, 7, 9, 20)
                for name, data in [
                    ("two image chunks", png_chunk(b"IDAT", b"")),
                    ("a private image chunk", png_chunk(b"prVt", png_chunk(b"IDAT", b"") + TITLE)),
                    ("an image and a text", TITLE),
                    ("an image with a private image behind it", PRIVATE_IMAGE + TITLE),
                ]
            },
            **{
                f"palette behind {count} text chunks and PLTE in {name}, {after} more": indexed_png(
                    TITLE * count + data + png_chunk(b"PLTE", bytes(3)) + TITLE * after
                )
                for name, data in FALSE_PALETTES.items()
                for count, after in ((0, 0), (0, 1), (5, 2), (6, 9), (9, 0), (9, 9))
            },
            **{
                f"nine text chunks, another image in a private chunk {place}": image
                for place, image in [
                    ("before the image", png(extra=TITLE * 9 + PRIVATE_IMAGE)),
                    ("before the palette", indexed_png(TITLE * 9 + PRIVATE_IMAGE + PALETTE)),
                    ("behind the palette", indexed_png(TITLE * 9 + PALETTE + PRIVATE_IMAGE)),
                    ("behind the image", behind_image(png(extra=TITLE * 9), PRIVATE_IMAGE)),
                    *(
                        (
                            f"behind the image, then {count} text chunks",
                            behind_image(png(extra=TITLE * 9), PRIVATE_IMAGE + TITLE * count),
                        )
                        for count in (1, 2, 20)
                    ),
                    (
                        "before and behind the image, then a text chunk",
                        behind_image(png(extra=TITLE * 9 + PRIVATE_IMAGE), PRIVATE_IMAGE + TITLE),
                    ),
                    (
                        "on both sides of the palette and behind the image, then a text chunk",
                        behind_image(
                            indexed_png(TITLE * 9 + PRIVATE_IMAGE + PALETTE + PRIVATE_IMAGE),
                            PRIVATE_IMAGE + TITLE,
                        ),
                    ),
                    (
                        "behind the palette and nine text chunks",
                        indexed_png(TITLE * 9 + PALETTE + PRIVATE_IMAGE + TITLE * 9),
                    ),
                    (
                        "between a palette and nine text chunks, and at the end",
                        behind_image(
                            indexed_png(PALETTE + PRIVATE_IMAGE + TITLE * 9), PRIVATE_IMAGE + TITLE
                        ),
                    ),
                    (
                        "behind the image with a palette, then two text chunks",
                        behind_image(indexed_png(TITLE * 9 + PALETTE), PRIVATE_IMAGE + TITLE * 2),
                    ),
                    (
                        "behind the image with a palette",
                        behind_image(indexed_png(TITLE * 9 + PALETTE), PRIVATE_IMAGE),
                    ),
                ]
            },
            "text with the word IDAT, then an image": png(
                extra=png_chunk(b"tEXt", b"Comment\x00about IDAT chunks")
            ),
            "text with 1,000 times IDAT, then an image": png(
                extra=png_chunk(b"tEXt", b"Comment\x00" + b"IDAT" * 1000)
            ),
            **{
                f"{count} text chunks before the image data": png(
                    extra=png_chunk(b"tEXt", b"Comment\x00about IDAT chunks") * count
                )
                for count in (2, 3, 4, 5, 6, 7, 8, 9, 20)
            },
            "an empty IDAT chunk before the image data": png(extra=png_chunk(b"IDAT", b"")),
            **{
                f"{count} text chunks, then {size} MiB of image data": png(
                    image=False,
                    extra=png_chunk(b"tEXt", b"Title\x00x") * count + large_image(size),
                )
                for count, size in ((8, 64), (9, 256))
            },
            **{
                f"2,000 times {word} {place} nine chunks": png_with_decoys(decoys, place)
                for word, decoys in [
                    ("IDAT in a text", png_chunk(b"tEXt", b"Comment\x00" + b"IDAT" * 2000)),
                    ("IDATx in a text", png_chunk(b"tEXt", b"Comment\x00" + b"IDATx" * 2000)),
                    ("IDATx in binary data", png_chunk(b"prVt", b"\x00\x00\x00\x01IDATx" * 2000)),
                ]
                for place in ("before", "between the image and", "behind the image and")
            },
            "text after the image": png()[:-12] + png_chunk(b"tEXt", b"Title\x00x") + png()[-12:],
        },
        {
            **{
                f"not a PNG, byte 24 is {depth}": patch(FILLER, 24, bytes([depth]))
                for depth in (1, 2, 4, 8, 16)
            },
            "PNG magic only": patch(bytes(64), 0, png()[:8]),
            "invalid depth": png(depth=3),
            "invalid colour type": png(colour=5),
            **{
                f"indexed colours, {name}, {count} text chunks": indexed_png(
                    png_chunk(b"tEXt", b"Title\x00PLTE") * count + palette
                )
                for name, palette in [
                    ("no palette", b""),
                    ("empty palette", png_chunk(b"PLTE", b"")),
                    ("palette of 4 bytes", png_chunk(b"PLTE", bytes(4))),
                    ("palette with 257 colours", png_chunk(b"PLTE", bytes(771))),
                ]
                for count in (0, 9)
            },
            **{
                f"depth {depth} with {2 ** depth + 1} colours, {count} text chunks": indexed_png(
                    TITLE * count + png_chunk(b"PLTE", bytes(3 * 2**depth + 3)), depth=depth
                )
                for depth in (1, 2, 4, 8)
                for count in (0, 9)
            },
            **{
                f"indexed colours, {count} text chunks, PLTE only in {name}": indexed_png(
                    TITLE * count + data
                )
                for name, data in FALSE_PALETTES.items()
                for count in (0, 6, 9)
            },
            **{
                f"indexed colours, palette behind the image, {count} text chunks": indexed_png(
                    TITLE * count
                )[:-12]
                + png_chunk(b"tEXt", b"Title\x00x")
                + png_chunk(b"PLTE", bytes(3))
                + png_chunk(b"IEND", b"")
                for count in (0, 9)
            },
            **{
                f"indexed colours, {count} text chunks, palette behind the image, {name}": (
                    behind_image(indexed_png(TITLE * count), TITLE + chunks)
                )
                for count in (0, 1, 6, 9)
                for name, chunks in [
                    ("then another image", PALETTE + PRIVATE_IMAGE),
                    ("then text and another image", PALETTE + TITLE * 2 + PRIVATE_IMAGE + TITLE),
                    ("then much text and another image", PALETTE + TITLE * 9 + PRIVATE_IMAGE),
                    ("between two images", PRIVATE_IMAGE + PALETTE + PRIVATE_IMAGE * 2 + TITLE),
                    ("then the word IDAT", PALETTE + png_chunk(b"prVt", b"\0\0\0\1IDATx")),
                ]
            },
            **{
                f"depth {depth} is not allowed for colour type {colour}": png(depth, colour)
                for colour in (0, 2, 3, 4, 6)
                for depth in (1, 2, 4, 8, 16)
                if (depth, colour) not in PNG_FORMATS
            },
            "invalid filter method": png(filter_method=1),
            "no IDAT chunk": png(image=False),
            "only text with the word IDAT": png(
                image=False, extra=png_chunk(b"tEXt", b"Comment\x00about IDAT chunks")
            ),
            "only text that ends with IDAT": png(
                image=False, extra=png_chunk(b"tEXt", b"Comment\x00IDAT")
            ),
            **{
                f"{count} text chunks, empty IDAT, {between} more, then palette": indexed_png(
                    TITLE * count + png_chunk(b"IDAT", b"") + TITLE * between + PALETTE
                )
                for count in (0, 1, 6, 9, 20)
                for between in (0, 5, 9)
            },
            **{
                f"{count} text chunks, {name}, {between} text chunks, then palette": indexed_png(
                    TITLE * count + chunks + TITLE * between + PALETTE
                )
                for count in (7, 20)
                for between in (0, 9)
                for name, chunks in [
                    ("private image chunk, empty IDAT", HIDDEN_IMAGE + EMPTY_IMAGE),
                    ("empty IDAT, private image chunk", EMPTY_IMAGE + HIDDEN_IMAGE),
                ]
            },
            **{
                f"{count} text chunks, image, {between} more, palette and {name}": behind_image(
                    indexed_png(TITLE * count), TITLE * between + PALETTE + data
                )
                for count in (0, 1, 5, 6, 7, 9, 20)
                for between in (0, 1, 2, 4, 5, 9, 20)
                for name, data in [
                    ("nothing", b""),
                    ("an empty image chunk", png_chunk(b"IDAT", b"")),
                    ("more image data", png_chunk(b"IDAT", zlib.compress(bytes(2)))),
                    ("a text, then more image data", TITLE + png_chunk(b"IDAT", b"x\x9c")),
                ]
            },
            **{
                f"{count} text chunks, and only a private chunk with an image in it, {name}": data
                for count in (0, 6, 9, 20)
                for name, data in [
                    ("truecolour", png(image=False, extra=TITLE * count + PRIVATE_IMAGE)),
                    (
                        "indexed colours",
                        indexed_png(TITLE * count + PRIVATE_IMAGE, image=False),
                    ),
                    ("no palette", indexed_png(TITLE * count + PRIVATE_IMAGE)),
                    (
                        "no palette, behind the image",
                        behind_image(indexed_png(TITLE * count), PRIVATE_IMAGE),
                    ),
                    (
                        "no palette, behind the image, then a text chunk",
                        behind_image(indexed_png(TITLE * count), PRIVATE_IMAGE + TITLE),
                    ),
                    (
                        "truecolour, then a text chunk",
                        png(image=False, extra=TITLE * count + PRIVATE_IMAGE + TITLE),
                    ),
                    (
                        "twice, then a text chunk",
                        png(image=False, extra=TITLE * count + PRIVATE_IMAGE * 2 + TITLE),
                    ),
                    (
                        "with an image inside of it",
                        png(
                            image=False,
                            extra=TITLE * count
                            + png_chunk(b"prVt", png(extra=PRIVATE_IMAGE, colour=3))
                            + TITLE,
                        ),
                    ),
                ]
            },
            **{
                f"private chunk with an image in it, after {count} text chunks": png(
                    image=False,
                    extra=png_chunk(b"tEXt", b"Title\x00x") * count + png_chunk(b"prVt", png()),
                )
                for count in range(1, 8)
            },
            **{
                f"only {count} text chunks with the word IDAT": png(
                    image=False,
                    extra=png_chunk(b"tEXt", b"Comment\x00about IDAT chunks") * count,
                )
                for count in range(2, 16)
            },
            **{
                f"IDAT chunk without compressed data, after {count} text chunks": png(
                    image=False,
                    extra=png_chunk(b"tEXt", b"Title\x00x") * count + png_chunk(b"IDAT", b"data"),
                )
                for count in (0, 8, 9)
            },
            "empty IDAT chunk": png(image=False, extra=png_chunk(b"IDAT", b"")),
            "IDAT chunk longer than the file": patch(png(), 33, b"\x00\x00\x10\x00"),
            "no IEND chunk": png()[:-12],
            **{
                f"{count} text chunks, zeros after the image": png(
                    extra=png_chunk(b"tEXt", b"Title\x00x") * count
                )[:-12]
                + bytes(12)
                + png_chunk(b"IEND", b"")
                for count in (0, 8, 9)
            },
        },
    ),
    (
        "private/archives/gzip.yar",
        "GZIP_Structure",
        {
            "unknown OS": patch(GZIP, 9, b"\xff"),
            "Unix": patch(GZIP, 9, b"\x03"),
            "empty, unknown OS": patch(EMPTY_GZIP, 9, b"\xff"),
            "empty, Unix": patch(EMPTY_GZIP, 9, b"\x03"),
            "with a file name": gzip_fields(8, GZIP[10:]),
            "comment of 1,024 bytes": gzip_fields(16, comment=b"c" * 1024),
            "name and comment of 100,000 bytes": gzip_fields(
                24, name=b"n" * 100000, comment=b"c" * 100000
            ),
            **{f"empty, flags {flags}": gzip_fields(flags) for flags in range(32)},
        },
        {
            "not gzip, byte 9 is 255": patch(FILLER, 9, b"\xff"),
            "unknown OS, reserved flag set": patch(patch(GZIP, 9, b"\xff"), 3, b"\x80"),
            "empty, unknown OS, reserved flag set": patch(
                patch(EMPTY_GZIP, 9, b"\xff"), 3, b"\x80"
            ),
            "undefined OS": patch(GZIP, 9, b"\x64"),
            **{
                f"no compressed stream, flags {flags}": gzip_fields(flags, EMPTY_GZIP[-8:])
                for flags in range(32)
            },
            "file name without an end": gzip_fields(8, b"", name=b"a" * 5000)[:-1],
            "long comment, no compressed stream": gzip_fields(
                16, EMPTY_GZIP[-8:], comment=b"c" * 5000
            ),
            "header and trailer without a compressed stream": patch(
                EMPTY_GZIP[:10] + EMPTY_GZIP[-8:], 9, b"\x03"
            ),
        },
    ),
]

# Files that is_consistent() has to refuse, although each row that they have is right
INCONSISTENT = {
    **{
        f"{kind}, {name}": pdf(after=[OTHER_STREAM] * count, unlisted=unlisted, **options)
        for kind, count, options in [
            ("table", 4, {}),
            ("xref stream", 3, {"version": b"1.7", "xref_stream": True}),
            ("hybrid", 3, {"version": b"1.5", "hybrid": True}),
        ]
        for name, unlisted in [
            ("no row for the last object", (7,)),
            ("a free row for an object in the middle", (6,)),
            ("no row for the objects behind the page", (5, 6, 7)),
        ]
    },
    "hybrid, an object only in its table": pdf(version=b"1.5", hybrid=True).replace(
        b"/Size 5 /W", b"/Size 4 /W"
    ),
    "xref stream, the same object twice": pdf(
        version=b"1.7", xref_stream=True, after=[OTHER_STREAM] * 2
    ).replace(b"6 0 obj", b"5 0 obj"),
    "xref stream, an object that no row can name": pdf(version=b"1.7", xref_stream=True).replace(
        b"startxref", UNLISTED_STREAM + b"startxref"
    ),
}


def check_fixtures():
    """The number of checks of the PDF samples themselves, and of those that failed."""
    matching = next(samples for _, rule, samples, _ in CASES if rule == "PDF_Structure")
    failures = 0
    for expected, samples in ((True, matching), (False, INCONSISTENT)):
        for name, data in samples.items():
            if is_consistent(data) != expected:
                failures += 1
                wanted = "should list" if expected else "should not count as a file that lists"
                print(f"FAIL PDF sample: {name} {wanted} all its objects")
    return len(matching) + len(INCONSISTENT), failures


def scan(rule_file, rule, sample, description):
    """Report whether the rule matches; description names the scan if it fails."""
    command = [*YARA, "-w", str(rule_file), str(sample)]
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=False)
    except OSError as error:
        sys.exit(
            f"Cannot run '{YARA[0]}': {error.strerror}. Install YARA, or set YARA to its path, "
            "for example: make test-file-types YARA=/opt/yara/bin/yara"
        )
    if result.returncode != 0:
        sys.exit(f"{shlex.join(YARA)} failed on {description}:\n{result.stderr}")
    return any(line.split(" ", 1)[0] == rule for line in result.stdout.splitlines())


def main():
    checks, failures = check_fixtures()
    with tempfile.TemporaryDirectory() as directory:
        rule_file, sample = Path(directory, "check.yar"), Path(directory, "sample.bin")
        for path, rule, matching, other in CASES:
            # yara does not report private rules, so wrap the rule in a public one.
            rule_file.write_text(
                f'include "{SRC / path}"\nrule Check {{ condition: {rule} }}\n', encoding="utf-8"
            )
            for expected, samples in ((True, matching), (False, other)):
                for name, data in samples.items():
                    sample.write_bytes(data)
                    checks += 1
                    description = f"{path}, {rule}, sample '{name}'"
                    if scan(rule_file, "Check", sample, description) != expected:
                        failures += 1
                        wanted = "should match" if expected else "should not match"
                        print(f"FAIL {rule}: {name} {wanted}")
    print(f"{checks - failures} of {checks} file-type checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
