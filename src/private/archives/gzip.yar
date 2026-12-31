private rule GZIP_Structure
{
    meta:
        description = "Detects valid, decompressable GZIP files"
        reference_files = "empty.gz (bfaacf2ee635cc5f746fc2c042748b0e)"
        author = "ThreatFlux"
        date = "2024-12-31"
        version = "1.1"
        file_type = "GZIP"

    condition:
        // Basic GZIP header check
        uint16(0) == 0x8B1F and        // GZIP magic number
        uint8(2) == 0x08 and           // Compression method (must be 8 for DEFLATE)

        // Valid flags check (bits 0-7)
        uint8(3) & 0xE0 == 0 and       // Reserved flags must be zero

        // Must have room for an empty stream(2) and the footer(8) after the header(10) and
        // its optional fields: extra data (flag 4) with its length, name (8), comment (16)
        // and checksum (2). Name and comment end with a NUL byte.
        for any start in (10 + ((uint8(3) & 4) \ 4) * (2 + uint16(10))) : (
            (
                (uint8(3) & 0x18) == 0 and
                filesize >= start + (uint8(3) & 2) + 10
            ) or
            // A search for the end of a field stops at the first NUL byte in a valid file
            for any first in (start..filesize-11) : (
                uint8(first) == 0 and     // End of the name, or of a comment without a name
                (
                    (
                        ((uint8(3) & 0x18) == 8 or (uint8(3) & 0x18) == 16) and
                        filesize >= first + 1 + (uint8(3) & 2) + 10
                    ) or
                    (
                        (uint8(3) & 0x18) == 0x18 and
                        for any second in (first+1..filesize-11) : (
                            uint8(second) == 0 and     // End of the comment
                            filesize >= second + 1 + (uint8(3) & 2) + 10
                        )
                    )
                )
            )
        ) and

        // OS type must be valid (0-13 or 255)
        (uint8(9) <= 13 or uint8(9) == 255)
}