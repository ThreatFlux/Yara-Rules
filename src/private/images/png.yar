private rule PNG_Structure
{
    meta:
        description = "Detects valid, viewable PNG files"
        reference_files = "1px.png (73acd0b4a2391d4bbd9765aca5db19dc)"
        author = "ThreatFlux"
        date = "2024-12-31"
        version = "1.1"
        file_type = "PNG"

    strings:
        // "IDAT" between a length and the first byte of the compressed data, which names the
        // method (8) and the size of the window. A length below 512 MB starts with a byte that
        // is not in text, so only the other string can match text.
        $idat = { (0? | 1?) ?? ?? ?? 49 44 41 54 (08 | 18 | 28 | 38 | 48 | 58 | 68 | 78) }
        // All IDAT headers, including empty chunks, for palette ordering.
        $idat_header = { (0? | 1? | 2? | 3? | 4? | 5? | 6? | 7?) ?? ?? ?? 49 44 41 54 }
        $large_idat = { (2? | 3? | 4? | 5? | 6? | 7?) ?? ?? ?? 49 44 41 54 (08 | 18 | 28 | 38 | 48 | 58 | 68 | 78) }
        // The start of an image, and its last chunk. Both are also there for an image that is
        // inside a chunk, such as a thumbnail.
        $start = { 89 50 4E 47 0D 0A 1A 0A 00 00 00 0D 49 48 44 52 }
        $iend = { 00 00 00 00 49 45 4E 44 AE 42 60 82 }
        // A palette of at most 1,023 bytes
        $palette = { 00 00 (00 | 01 | 02 | 03) ?? 50 4C 54 45 }

    condition:
        // Signature validation
        uint32be(0) == 0x89504E47 and     // PNG magic
        uint32be(4) == 0x0D0A1A0A and     // PNG magic continuation

        // IHDR chunk validation (must be first chunk)
        uint32be(8) == 0x0000000D and     // Length of IHDR must be 13
        uint32be(12) == 0x49484452 and    // "IHDR"

        // Image dimensions must be non-zero
        uint32be(16) != 0 and             // Width > 0
        uint32be(20) != 0 and             // Height > 0

        // Bit depths that the color type allows
        (
            // Grayscale (0) and indexed color (3), which has no 16-bit samples
            (uint8(25) == 0 and uint8(24) == 16) or
            (
                (uint8(25) == 0 or uint8(25) == 3) and
                (uint8(24) == 1 or uint8(24) == 2 or uint8(24) == 4 or uint8(24) == 8)
            ) or
            // Truecolor (2), and grayscale (4) or truecolor (6) with alpha
            (
                (uint8(25) == 2 or uint8(25) == 4 or uint8(25) == 6) and
                (uint8(24) == 8 or uint8(24) == 16)
            )
        ) and

        // Compression method must be 0
        uint8(26) == 0 and

        // Filter method must be 0
        uint8(27) == 0 and

        // Interlace method must be 0 or 1
        uint8(28) <= 1 and

        // At least one image data chunk, not just the letters IDAT in another chunk.
        // The first chunk after IHDR starts at byte 33, and the next one 12 bytes plus its
        // length later. Every loop stays at a chunk or moves on by one or two, so that the
        // innermost one gets to the start of each of the first nine chunks.
        (
            for any a in (
                33,
                45 + uint32be(33),
                57 + uint32be(33) + uint32be(45 + uint32be(33))
            ) : (
                for any b in (
                    a,
                    a + 12 + uint32be(a),
                    a + 24 + uint32be(a) + uint32be(a + 12 + uint32be(a))
                ) : (
                    for any c in (
                        b,
                        b + 12 + uint32be(b),
                        b + 24 + uint32be(b) + uint32be(b + 12 + uint32be(b))
                    ) : (
                        for any d in (
                            c,
                            c + 12 + uint32be(c),
                            c + 24 + uint32be(c) + uint32be(c + 12 + uint32be(c))
                        ) : (
                            // "IDAT", with data that starts like in $idat. The next chunk has
                            // to be whole too: IDAT, IEND, or an optional one, which starts
                            // with a lowercase letter.
                            uint32be(d + 4) == 0x49444154 and
                            (uint8(d + 8) & 0x8F) == 0x08 and
                            uint32be(d) > 0 and
                            d + 24 + uint32be(d) + uint32be(d + 12 + uint32be(d)) <= filesize and
                            (
                                uint32be(d + 16 + uint32be(d)) == 0x49444154 or
                                uint32be(d + 16 + uint32be(d)) == 0x49454E44 or
                                (
                                    uint8(d + 16 + uint32be(d)) >= 0x61 and
                                    uint8(d + 16 + uint32be(d)) <= 0x7A
                                )
                            )
                        )
                    )
                )
            ) or

            // Few files have more chunks before the image data. YARA cannot nest more loops,
            // so this looks for the same behind the ninth chunk, wherever the strings match.
            // Other data can match them many times, before the image data or after it, so this
            // looks at the first and the last 1,000 places of each.
            for any i in (1..1000) : (
                for any c in (
                    @idat[i], @idat[#idat + 1 - i],
                    @large_idat[i], @large_idat[#large_idat + 1 - i]
                ) : (
                    uint32be(c) > 0 and
                    c + 24 + uint32be(c) + uint32be(c + 12 + uint32be(c)) <= filesize and
                    (
                        uint32be(c + 16 + uint32be(c)) == 0x49444154 or
                        uint32be(c + 16 + uint32be(c)) == 0x49454E44 or
                        (
                            uint8(c + 16 + uint32be(c)) >= 0x61 and
                            uint8(c + 16 + uint32be(c)) <= 0x7A
                        )
                    ) and
                    // Behind the ninth chunk
                    for any a in (
                        69 + uint32be(33) + uint32be(45 + uint32be(33)) +
                        uint32be(57 + uint32be(33) + uint32be(45 + uint32be(33)))
                    ) : (
                        for any b in (
                            a + 36 + uint32be(a) + uint32be(a + 12 + uint32be(a)) +
                            uint32be(a + 24 + uint32be(a) + uint32be(a + 12 + uint32be(a)))
                        ) : (
                            c >= b + 36 + uint32be(b) + uint32be(b + 12 + uint32be(b)) +
                                uint32be(b + 24 + uint32be(b) + uint32be(b + 12 + uint32be(b)))
                        )
                    ) and
                    // Not in an image inside another chunk, which ends later. If such images
                    // follow, all those before have to end first. The file itself has the
                    // first start.
                    (
                        not $iend in (c..filesize-13) or
                        for any n in (0..50) : (
                            (n == 0 or @iend[n] < c) and c < @start[n + 2]
                        )
                    )
                )
            )
        ) and

        // Indexed color needs a palette before the image data, with at least one color of
        // 3 bytes, and no more colors than the bit depth can count: 2, 4, 16 or 256
        (
            uint8(25) != 3 or

            // The palette is one of the first seven chunks, and none of those before it is image
            // data, so that it is before all of it. Each line checks a chunk that is passed.
            for any a in (
                33,
                45 + uint32be(33),
                57 + uint32be(33) + uint32be(45 + uint32be(33))
            ) : (
                (a == 33 or uint32be(37) != 0x49444154) and
                (a <= 45 + uint32be(33) or uint32be(49 + uint32be(33)) != 0x49444154) and
                for any b in (
                    a,
                    a + 12 + uint32be(a),
                    a + 24 + uint32be(a) + uint32be(a + 12 + uint32be(a))
                ) : (
                    (b == a or uint32be(a + 4) != 0x49444154) and
                    (
                        b <= a + 12 + uint32be(a) or
                        uint32be(a + 16 + uint32be(a)) != 0x49444154
                    ) and
                    for any c in (
                        b,
                        b + 12 + uint32be(b),
                        b + 24 + uint32be(b) + uint32be(b + 12 + uint32be(b))
                    ) : (
                        (c == b or uint32be(b + 4) != 0x49444154) and
                        (
                            c <= b + 12 + uint32be(b) or
                            uint32be(b + 16 + uint32be(b)) != 0x49444154
                        ) and
                        uint32be(c + 4) == 0x504C5445 and    // "PLTE"
                        uint32be(c) > 0 and uint32be(c) % 3 == 0 and
                        uint32be(c) <= 3 * (1 << uint8(24))
                    )
                )
            ) or

            // Later, a palette is what looks like one and is followed by another chunk. None of
            // the first seven chunks is image data then.
            not (
                for any a in (
                    33,
                    45 + uint32be(33),
                    57 + uint32be(33) + uint32be(45 + uint32be(33))
                ) : (
                    for any b in (
                        a,
                        a + 12 + uint32be(a),
                        a + 24 + uint32be(a) + uint32be(a + 12 + uint32be(a))
                    ) : (
                        uint32be(b + 4) == 0x49444154 or
                        uint32be(b + 16 + uint32be(b)) == 0x49444154 or
                        uint32be(
                            b + 28 + uint32be(b) + uint32be(b + 12 + uint32be(b))
                        ) == 0x49444154
                    )
                )
            ) and
            for any i in (1..1000) : (
                // Each palette is compared with each start of image data, so if there are many
                // of those, this looks at the first and the last 10 palettes only
                (i <= 10 or #idat_header <= 100) and
                for any c in (@palette[i], @palette[#palette + 1 - i]) : (
                    uint32be(c) > 0 and uint32be(c) % 3 == 0 and
                    uint32be(c) <= 3 * (1 << uint8(24)) and
                    // From the seventh chunk on
                    for any a in (
                        69 + uint32be(33) + uint32be(45 + uint32be(33)) +
                        uint32be(57 + uint32be(33) + uint32be(45 + uint32be(33)))
                    ) : (
                        c >= a + 36 + uint32be(a) + uint32be(a + 12 + uint32be(a)) +
                            uint32be(a + 24 + uint32be(a) + uint32be(a + 12 + uint32be(a)))
                    ) and
                    for any d in (c + 12 + uint32be(c)) : (
                        d + 12 + uint32be(d) <= filesize and
                        (
                            uint32be(d + 4) == 0x49444154 or
                            (uint8(d + 4) >= 0x61 and uint8(d + 4) <= 0x7A)
                        ) and
                        // The image data is one of the six chunks behind it, or follows later
                        (
                            for any e in (
                                d,
                                d + 36 + uint32be(d) + uint32be(d + 12 + uint32be(d)) +
                                    uint32be(
                                        d + 24 + uint32be(d) + uint32be(d + 12 + uint32be(d))
                                    )
                            ) : (
                                uint32be(e + 4) == 0x49444154 or
                                uint32be(e + 16 + uint32be(e)) == 0x49444154 or
                                uint32be(
                                    e + 28 + uint32be(e) + uint32be(e + 12 + uint32be(e))
                                ) == 0x49444154
                            ) or
                            for any e in (
                                d + 36 + uint32be(d) + uint32be(d + 12 + uint32be(d)) +
                                    uint32be(
                                        d + 24 + uint32be(d) + uint32be(d + 12 + uint32be(d))
                                    )
                            ) : (
                                // More than IEND follows
                                e + 48 + uint32be(e) + uint32be(e + 12 + uint32be(e)) +
                                    uint32be(
                                        e + 24 + uint32be(e) + uint32be(e + 12 + uint32be(e))
                                    ) < filesize
                            )
                        )
                    ) and
                    (
                        ($large_idat in (c..filesize) and filesize > 512MB) or
                        for any n in (0..50) : (
                            (
                                (n == 0 or @iend[n] < c) and
                                (
                                    $idat in (c..@start[n + 2]) or
                                    (#start == n + 1 and $idat in (c..filesize))
                                )
                            ) or
                            (
                                @iend[n] > c and
                                (
                                    $idat in (@iend[n]..@start[n + 2]) or
                                    (#start == n + 1 and $idat in (@iend[n]..filesize))
                                )
                            )
                        )
                    ) and
                    // No image data before it. The first seven chunks were checked above, so this
                    // looks from there on. Other data can have the same bytes as the start of
                    // image data. It counts as a chunk if the palette is one of the seven chunks
                    // behind it, or if all seven have a name of letters.
                    not (
                        for any k in (1..#idat_header) : (
                            @idat_header[k] < c and
                            for any a in (
                                69 + uint32be(33) + uint32be(45 + uint32be(33)) +
                                    uint32be(57 + uint32be(33) + uint32be(45 + uint32be(33)))
                            ) : (
                                @idat_header[k] >= a + 36 + uint32be(a) + uint32be(a + 12 + uint32be(a)) +
                                    uint32be(a + 24 + uint32be(a) + uint32be(a + 12 + uint32be(a)))
                            ) and
                            (
                                for any d in (
                                    @idat_header[k] + 12 +
                                        uint32be(@idat_header[k]),
                                    @idat_header[k] + 48 +
                                        uint32be(@idat_header[k]) +
                                        uint32be(@idat_header[k] + 12 + uint32be(@idat_header[k])) +
                                        uint32be(@idat_header[k] + 24 + uint32be(@idat_header[k]) + uint32be(@idat_header[k] + 12 + uint32be(@idat_header[k]))) +
                                        uint32be(@idat_header[k] + 36 + uint32be(@idat_header[k]) + uint32be(@idat_header[k] + 12 + uint32be(@idat_header[k])) + uint32be(@idat_header[k] + 24 + uint32be(@idat_header[k]) + uint32be(@idat_header[k] + 12 + uint32be(@idat_header[k]))))
                                ) : (
                                    d == c or
                                    d + 12 + uint32be(d) == c or
                                    d + 24 + uint32be(d) + uint32be(d + 12 + uint32be(d)) == c or
                                    d + 36 + uint32be(d) + uint32be(d + 12 + uint32be(d)) +
                                        uint32be(d + 24 + uint32be(d) + uint32be(d + 12 + uint32be(d))) == c
                                ) or
                                for all d in (
                                    @idat_header[k] + 12 +
                                        uint32be(@idat_header[k]),
                                    @idat_header[k] + 48 +
                                        uint32be(@idat_header[k]) +
                                        uint32be(@idat_header[k] + 12 + uint32be(@idat_header[k])) +
                                        uint32be(@idat_header[k] + 24 + uint32be(@idat_header[k]) + uint32be(@idat_header[k] + 12 + uint32be(@idat_header[k]))) +
                                        uint32be(@idat_header[k] + 36 + uint32be(@idat_header[k]) + uint32be(@idat_header[k] + 12 + uint32be(@idat_header[k])) + uint32be(@idat_header[k] + 24 + uint32be(@idat_header[k]) + uint32be(@idat_header[k] + 12 + uint32be(@idat_header[k]))))
                                ) : (
                                    uint32be(d + 4) & 0xC0C0C0C0 == 0x40404040 and
                                    uint32be(d + 16 + uint32be(d)) & 0xC0C0C0C0 == 0x40404040 and
                                    uint32be(
                                        d + 28 + uint32be(d) + uint32be(d + 12 + uint32be(d))
                                    ) & 0xC0C0C0C0 == 0x40404040 and
                                    uint32be(
                                        d + 40 + uint32be(d) + uint32be(d + 12 + uint32be(d)) +
                                        uint32be(d + 24 + uint32be(d) + uint32be(d + 12 + uint32be(d)))
                                    ) & 0xC0C0C0C0 == 0x40404040
                                )
                            ) and
                            // A chunk that starts up to 4 KB before it, has it in its data and ends
                            // before the palette shows that it is not a chunk of the file. Names
                            // have four letters, the third one in upper case.
                            not (
                                for any n in (8..4096) : (
                                    uint32be(@idat_header[k] - n) >= n and
                                    @idat_header[k] - n + 12 + uint32be(@idat_header[k] - n) <= c and
                                    uint32be(@idat_header[k] - n + 4) & 0xC0C0E0C0 == 0x40404040 and
                                    uint32be(
                                        @idat_header[k] - n + 16 + uint32be(@idat_header[k] - n)
                                    ) & 0xC0C0E0C0 == 0x40404040
                                )
                            ) and
                            (
                                not $iend in (@idat_header[k]..filesize-13) or
                                for any n in (0..50) : (
                                    (n == 0 or @iend[n] < @idat_header[k]) and
                                    @idat_header[k] < @start[n + 2]
                                )
                            )
                        )
                    ) and
                    // Not in an image inside another chunk, as above
                    (
                        not $iend in (c..filesize-13) or
                        for any n in (0..50) : (
                            (n == 0 or @iend[n] < c) and c < @start[n + 2]
                        )
                    )
                )
            )
        ) and

        // Must end with IEND chunk
        uint32be(filesize-8) == 0x49454E44   // "IEND"
}