private rule TAR_Structure
{
    meta:
        description = "Detects valid, extractable TAR archives"
        reference_files = "empty.tar (1276481102f218c981e0324180bafd9f)"
        author = "ThreatFlux"
        date = "2024-12-31"
        version = "1.1"
        file_type = "TAR"

    condition:
        // Header validation. An archive without files, like empty.tar, is only zero
        // bytes and has no header, so it does not match.
        uint32be(257) == 0x75737461 and     // "usta" in "ustar"
        (uint32be(261) == 0x72003030 or     // "r\0" and version "00" - POSIX
         uint32be(261) == 0x72202000) and   // "r " and version " \0" - GNU

        // Basic structure validation
        filesize >= 512 and                 // Minimum size (at least one block)
        filesize % 512 == 0 and             // Size must be multiple of 512 bytes

        // Checksum validation - first byte must be valid octal
        (uint8(148) >= 0x30 and uint8(148) <= 0x37) and

        // Mode field must start with valid octal
        (uint8(100) >= 0x30 and uint8(100) <= 0x37) and

        // Size field must start with valid octal or be null/space
        (uint8(124) == 0x20 or uint8(124) == 0x00 or
         (uint8(124) >= 0x30 and uint8(124) <= 0x37))
}