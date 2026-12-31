private rule ICO_Structure
{
    meta:
        description = "Detects valid, usable ICO/CUR files"
        reference_files = "1px.ico (ed5a964e00f4a03ab201efe358667914)"
        author = "ThreatFlux"
        date = "2024-12-31"
        version = "1.1"
        file_type = "ICO/CUR"

    condition:
        // Header validation
        uint16(0) == 0x0000 and                // Reserved (must be 0)
        (uint16(2) == 0x0001 or               // ICO type
         uint16(2) == 0x0002) and             // CUR type

        // Number of images validation
        uint16(4) > 0 and                     // Must have at least one image
        uint16(4) <= 255 and                  // Max 255 images allowed

        // Directory entry validation
        (
            for all i in (0..uint16(4)-1):    // For each declared image
            (
                // Width and height (bytes 6 and 7) can hold any value: 0 means 256 pixels

                // Color information
                uint8(8 + (i * 16)) <= 32 and     // Valid color palette size
                uint8(9 + (i * 16)) == 0 and      // Reserved must be 0

                // Valid size and offset
                uint32(14 + (i * 16)) > 0 and     // Size must be non-zero
                // The image must start after the header and all directory entries
                uint32(18 + (i * 16)) >= 6 + (uint16(4) * 16) and
                // The whole image must be within the file
                uint32(18 + (i * 16)) + uint32(14 + (i * 16)) <= filesize
            )
        ) and

        // Minimum size validation
        filesize >= (6 + (uint16(4) * 16)) and    // Header + all directory entries

        // Maximum reasonable size check
        filesize < 10MB                           // Reasonable maximum size
}