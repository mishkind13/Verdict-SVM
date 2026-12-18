// Extracted single detection rule from OpenPetya-Defense by Andrew Quill (Apache-2.0).
rule OpenPetya_MBR_Stage1_v2
{
    meta:
        author        = "Andrew Quill"
        date          = "2026-05-24"
        modified      = "2026-05-24"
        version       = "2.0"
        license       = "Apache-2.0"
        tlp           = "TLP:CLEAR"
        rule_id       = "5c3a1a40-9d0d-4f6b-b15b-1fae6f9f0c04"
        description   = "OpenPetya / Petya-class stage-1 MBR (boot sector)"
        severity      = "critical"
        confidence    = "high"
        maltype       = "bootkit"
        mitre         = "T1542.003"
        reference     = "https://github.com/iss4cf0ng/OpenPetya"
        falsepositives = "Legitimate boot-sector tools (very rare in enterprise contexts)"
    strings:
        // INT 13h AH=0x41 ext-check, bx=0x55AA
        $ext_check = { B4 41 BB AA 55 }
        // INT 13h AH=0x42 LBA read
        $lba_read  = { B4 42 ?? ?? CD 13 }
        // DAP (Disk Address Packet) header bytes (size=0x10, reserved=0)
        $dap_hdr   = { 10 00 ?? 00 ?? ?? ?? ?? ?? ?? ?? ?? }
        // Print routine via INT 10h teletype AH=0x0E
        $print_te  = { B4 0E ?? ?? CD 10 }
    condition:
        filesize == 512
        and uint16(0x1FE) == 0xAA55           // boot signature
        and $ext_check
        and $lba_read
        and 1 of ($dap_hdr, $print_te)
}
