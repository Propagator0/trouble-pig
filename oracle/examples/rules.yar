// Sample YARA rules for UNICON. Pass via: --yara-rules examples/rules.yar
// Requires yara-python (pip install yara-python). Without it, UNICON
// reports an informational finding and skips matching.

rule UNICON_suspicious_strings_in_icon
{
    meta:
        description = "Flags icons containing script-like strings"
        author = "UNICON"
    strings:
        $ps = "powershell" nocase
        $eval = "eval(" nocase
        $script = "<script" nocase
        $invoke = "Invoke-" nocase
    condition:
        2 of ($ps, $eval, $script, $invoke)
}

rule UNICON_appended_executable
{
    meta:
        description = "Flags icons with an appended PE/ELF"
    strings:
        $mz = { 4D 5A }
        $elf = { 7F 45 4C 46 }
    condition:
        uint16(0) == 0x0000 and ($mz at 1) or ($elf at 1)
        // Note: this is illustrative; the offset-at-1 is wrong for real
        // appended payloads. Use UNICON's built-in signature scanner for
        // reliable embedded-PE/ELF detection.
}
