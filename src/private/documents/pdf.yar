private rule PDF_Structure
{
    meta:
        description = "Detects valid, readable PDF files"
        reference_files = "minimal.pdf (4a6f4ff8596321eea6fa482e7adbed01)"
        author = "ThreatFlux"
        date = "2024-12-31"
        version = "1.1"
        file_type = "PDF"

    strings:
        $header = "%PDF-"
        $eof_marker = "%%EOF"
        // NUL is white space in a PDF, and a comment may stand where white space may
        // Each keyword stands at the start of a line, so it is not part of a comment itself
        // Pointer to the last cross-reference section, with the EOF marker that ends the file
        $startxref = /[\r\n][\s\x00]*startxref([\s\x00]|%[^\r\n]*[\r\n])+[0-9]+([\s\x00]|%([^%\r\n][^\r\n]*)?[\r\n])*%%EOF.{0,5}$/s
        // Table marker, then a subsection with at least one entry
        $xref = /[\r\n][\s\x00]*xref([\s\x00]|%[^\r\n]*[\r\n])+[0-9]+\s+[0-9]+([\s\x00]|%[^\r\n]*[\r\n])+[0-9]{10}\s+[0-9]{5}\s+[nf]/
        $trailer = /[\r\n][\s\x00]*trailer([\s\x00]|%[^\r\n]*[\r\n])*<</
        // PDF 1.5+ cross-reference stream. Its type is not in a comment, which starts with a %,
        // not in a string, which is in round brackets, and not in a list or dictionary inside
        // its own: from the start of the object, or up to the data, each bracket has its
        // partner. A match can only be about 1,000 bytes long, so there is one string for each.
        $xref_object = /obj([\s\x00]|%[^\r\n]*[\r\n])*<<([^()%<>\[\]]|%[^\r\n]*[\r\n]|\(([^\\()]|\\.|\(([^\\()]|\\.)*\))*\)|<[^<>]*>|(<<|\[)([^()%<>\[\]]|%[^\r\n]*[\r\n]|\(([^\\()]|\\.|\(([^\\()]|\\.)*\))*\)|<[^<>]*>|(<<|\[)([^()%<>\[\]]|%[^\r\n]*[\r\n]|\(([^\\()]|\\.|\(([^\\()]|\\.)*\))*\)|<[^<>]*>|(<<|\[)([^()%<>\[\]]|%[^\r\n]*[\r\n]|\(([^\\()]|\\.|\(([^\\()]|\\.)*\))*\)|<[^<>]*>)*(>>|\]))*(>>|\]))*(>>|\]))*\/Type([\s\x00]|%[^\r\n]*[\r\n])*\/XRef[\s\x00()<>\[\]{}\/%]/
        // The part of the dictionary that can be longer is the list of object numbers. If the
        // type is behind it on the same line, this starts in the list instead of at the line,
        // and that list must not be in a comment.
        $xref_stream = /([\r\n]([^%(\r\n]|\(([^\\()]|\\.|\(([^\\()]|\\.)*\))*\))*|[0-9\s\x00]{400}\]([^()%]|%[^\r\n]*[\r\n]|\(([^\\()]|\\.|\(([^\\()]|\\.)*\))*\))*)\/Type([\s\x00]|%[^\r\n]*[\r\n])*\/XRef([\s\x00{}\/][^()%<>\[\]]*)?((%[^\r\n]*[\r\n]|\(([^\\()]|\\.|\(([^\\()]|\\.)*\))*\)|<[^<>]*>|(<<|\[)([^()%<>\[\]]|%[^\r\n]*[\r\n]|\(([^\\()]|\\.|\(([^\\()]|\\.)*\))*\)|<[^<>]*>|(<<|\[)([^()%<>\[\]]|%[^\r\n]*[\r\n]|\(([^\\()]|\\.|\(([^\\()]|\\.)*\))*\)|<[^<>]*>|(<<|\[)([^()%<>\[\]]|%[^\r\n]*[\r\n]|\(([^\\()]|\\.|\(([^\\()]|\\.)*\))*\)|<[^<>]*>)*(>>|\]))*(>>|\]))*(>>|\]))[^()%<>\[\]]*)*>>([\s\x00]|%[^\r\n]*[\r\n])*stream[\r\n]/
        $long_comment = /([\r\n]|[0-9\s\x00]{20}\])([^%(\r\n]|\(([^\\()]|\\.|\(([^\\()]|\\.)*\))*\))*%[^\r\n]*\[[0-9 \t\x00]{400}/
        // The end of a dictionary with the start of its data
        $data = />>([\s\x00]|%[^\r\n]*[\r\n])*stream[\r\n]/
        // The end of an object with data, which the next object or section has to follow.
        // Otherwise it is text in a string or in a comment. At the start of a line it is not in
        // a comment, so there the next object can also be on the same line.
        $stream_end = /[\r\n][ \t]*endstream([\s\x00]|%[^\r\n]*[\r\n])*endobj([\s\x00]|%[^\r\n]*[\r\n])+([0-9]+\s+[0-9]+\s+obj|startxref|xref|trailer)|[^ \t\r\n%(]endstream([\s\x00]|%[^\r\n]*[\r\n])*endobj[ \t\x00]*(%[^\r\n]*)?[\r\n]([\s\x00]|%[^\r\n]*[\r\n])*([0-9]+\s+[0-9]+\s+obj|startxref|xref|trailer)/
        // The same with no data before it. One line end can end the line of stream and begin
        // the end of the object, so this starts at the marker. What follows the object ties it
        // to that end, because a string in the dictionary can have both markers too.
        $no_data = /[\s\x00>]stream[\r\n]\s*endstream([\s\x00]|%[^\r\n]*[\r\n])*endobj([\s\x00]|%[^\r\n]*[\r\n])+([0-9]+\s+[0-9]+\s+obj|startxref|xref|trailer)/
        // The same, the end of any other object, or the header, up to the next object
        $object_end = /^%PDF-[^\r\n]*[\r\n]([\s\x00]|%[^\r\n]*[\r\n])*[0-9]+\s+[0-9]+\s+obj|[\r\n][ \t]*endstream([\s\x00]|%[^\r\n]*[\r\n])*endobj([\s\x00]|%[^\r\n]*[\r\n])+([0-9]+\s+[0-9]+\s+obj|startxref|xref|trailer)|[^ \t\r\n%(]endstream([\s\x00]|%[^\r\n]*[\r\n])*endobj[ \t\x00]*(%[^\r\n]*)?[\r\n]([\s\x00]|%[^\r\n]*[\r\n])*([0-9]+\s+[0-9]+\s+obj|startxref|xref|trailer)|[\r\n][ \t\x00]*endobj([\s\x00]|%[^\r\n]*[\r\n])+([0-9]+\s+[0-9]+\s+obj|startxref|xref|trailer)|[^\r\n]endobj[ \t\x00]*(%[^\r\n]*)?[\r\n]([\s\x00]|%[^\r\n]*[\r\n])*([0-9]+\s+[0-9]+\s+obj|startxref|xref|trailer)/

    condition:
        // Header validation
        $header at 0 and
        uint8(5) >= 0x31 and          // Major version >= 1
        uint8(5) <= 0x37 and          // Major version <= 7
        uint8(6) == 0x2E and          // Decimal point
        uint8(7) >= 0x30 and          // Minor version >= 0
        uint8(7) <= 0x37 and          // Minor version <= 7

        // Basic structure requirements
        filesize > 32 and             // Minimum size for valid PDF
        $eof_marker in (filesize-10..filesize) and  // EOF marker near end

        // Required PDF elements
        $startxref and                // Final startxref pointer
        (
            ($xref and $trailer) or   // Cross-reference table with its trailer,
            // or the stream that replaces both. An object goes from one end to the next, and
            // its data has to start and end in it, and not be empty. The cross-reference stream
            // is near the end of the file, so this looks at the last 2,000 ends.
            $data and $stream_end and
            for any i in (0..2000) : (
                for any end in (@object_end[#object_end - i]) : (
                    // "ends" is a shortcut, because the string is slower
                    (uint32be(end + 1) == 0x656E6473 or $stream_end at end) and
                    for any start in (@object_end[#object_end - i - 1] + !object_end[#object_end - i - 1] - 3) : (
                        $xref_object at start or
                        ($xref_stream in (start..end) and not $long_comment in (start..end))
                    ) and
                    $data in (@object_end[#object_end - i - 1]..end) and
                    not $no_data in (@object_end[#object_end - i - 1]..end)
                )
            )
        ) and

        // Basic binary check
        uint8(1) == 0x50 and         // 'P'
        uint8(2) == 0x44 and         // 'D'
        uint8(3) == 0x46             // 'F'
}