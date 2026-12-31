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
        $idat = "IDAT"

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
        // Looking at the first 100 keeps the scan of a file full of these letters fast.
        for any i in (1..100) : (
            // Either the first chunk after IHDR or behind it
            (@idat[i] == 37 or @idat[i] >= 49 + uint32be(33)) and

            // It has data and ends before the IEND chunk
            uint32be(@idat[i]-4) > 0 and
            uint32be(@idat[i]-4) <= filesize - 20 - @idat[i] and

            // Another IDAT, IEND or an ancillary chunk, with a lowercase letter, follows
            (
                uint32be(@idat[i] + uint32be(@idat[i]-4) + 12) == 0x49444154 or
                uint32be(@idat[i] + uint32be(@idat[i]-4) + 12) == 0x49454E44 or
                (
                    uint8(@idat[i] + uint32be(@idat[i]-4) + 12) >= 0x61 and
                    uint8(@idat[i] + uint32be(@idat[i]-4) + 12) <= 0x7A
                )
            )
        ) and

        // Must end with IEND chunk
        uint32be(filesize-8) == 0x49454E44   // "IEND"
}