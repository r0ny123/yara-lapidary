// Vendored copy of a public rule, not original work of this repository.
// Source: https://github.com/Aakashraj04/Image-Guard---Image-Malware-Creation-and-Detection/blob/b9d6c2fb1eaf92fdce6dcfdc1043e4bfc6093d3a/Source%20Code/malicious_image_detection.yar
// Pinned: https://raw.githubusercontent.com/Aakashraj04/Image-Guard---Image-Malware-Creation-and-Detection/b9d6c2fb1eaf92fdce6dcfdc1043e4bfc6093d3a/Source%20Code/malicious_image_detection.yar
// Author: Aakashraj04
// License: unspecified
// Fetched: 2026-12-02
// Techniques: match-offset-arithmetic
// Expect: fail

rule MaliciousImageDetection
{
    meta:
        description = "Detects suspicious or malicious patterns in images across JPEG, PNG, GIF, and BMP formats"
        author = "Cybersecurity Analyst"
        date = "2024-11-13"
        license = "For educational and detection purposes only"
        filetype = "Image (JPEG, PNG, GIF, BMP)"
    
    strings:
        // Known executable headers embedded within images
        $mz_header = { 4D 5A }                         // MZ header (Windows Executable)
        $pe_header = { 50 45 00 00 }                   // PE header (Windows Portable Executable)
        $elf_header = { 7F 45 4C 46 }                  // ELF header (Unix Executable)
        $zip_header = { 50 4B 03 04 }                  // ZIP header (used for archives or embedded malware)

        // JPEG-specific patterns
        $jpeg_start = { FF D8 }                        // Start of JPEG file
        $jpeg_end = { FF D9 }                          // End of JPEG file
        $jfif_marker = { 4A 46 49 46 00 }              // JFIF header marker
        $exif_marker = { 45 78 69 66 00 00 }           // EXIF header marker
        
        // PNG-specific patterns
        $png_header = { 89 50 4E 47 0D 0A 1A 0A }      // PNG file signature
        $png_iend = { 49 45 4E 44 AE 42 60 82 }        // PNG end marker

        // GIF-specific patterns
        $gif_header_87a = { 47 49 46 38 37 61 }        // GIF87a format
        $gif_header_89a = { 47 49 46 38 39 61 }        // GIF89a format
        $gif_trailer = { 3B }                          // GIF end marker

        // BMP-specific patterns
        $bmp_header = { 42 4D }                        // BMP file signature
        $bmp_large_dib = { 7C 00 00 00 }               // Unusually large DIB header

        // Common patterns indicating hidden or embedded executable content
        $suspicious_exe = /application\/octet-stream/i // MIME type obfuscation
        $hex_encoded_script = /[0-9a-fA-F]{8,}/        // Potential hex-encoded data

        // Excessive metadata or hidden code markers
        $app_marker_excess = { FF E2 ?? ?? }           // Large APP2 segment
        $script_tag = /<script.*?>/i                   // Script tag (indicative of injection)

    condition:
        // JPEG format conditions
        (uint16(0) == 0xFFD8 and uint16(@jpeg_end[-2]) == 0xFFD9 and (
            any of ($mz_header, $pe_header, $elf_header, $zip_header) or // Embedded executables
            #jfif_marker > 2 or                                         // Excessive JFIF markers
            #exif_marker > 2                                            // Excessive EXIF markers
        )) or
        
        // PNG format conditions
        (uint32(0) == 0x89504E47 and uint64(@png_iend[-8]) == 0x49454E44AE426082 and (
            any of ($mz_header, $pe_header, $elf_header, $zip_header) or // Embedded executables
            #app_marker_excess > 1                                      // Unusual large APP markers
        )) or

        // GIF format conditions
        ((uint32(0) == 0x47494638 and ($gif_header_87a or $gif_header_89a)) and 
         (uint8(@gif_trailer[-1]) == 0x3B) and (
            any of ($mz_header, $pe_header, $elf_header, $zip_header) or // Embedded executables
            $script_tag                                                 // Script tags inside GIF
        )) or

        // BMP format conditions
        (uint16(0) == 0x424D and (
            any of ($mz_header, $pe_header, $zip_header) or             // Embedded executables
            #bmp_large_dib > 1                                          // Unusually large DIB header
        )) or

        // General conditions for unusual metadata or obfuscated code in any image format
        (filesize > 4000000 and any of ($suspicious_exe, $hex_encoded_script, $app_marker_excess))
}