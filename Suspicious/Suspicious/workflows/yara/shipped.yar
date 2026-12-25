// The rules shipped with Suspicious, written for it. Turn them off with workflows.yara.shipped_rules.
// The scan gives each file's lower-case name in `filename` (empty for a body).

rule program_named_as_document
{
    meta:
        points = 10
    condition:
        uint16(0) == 0x5A4D and filename matches /\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt)\s*\.(exe|scr|com|pif)[ .]*$/
}

rule html_smuggling
{
    // Script libraries build blobs too: what marks smuggling is that the page saves the file by itself.
    meta:
        points = 5
    strings:
        $blob = /new\s+Blob\s*\(/
        $bytes1 = "atob("
        $bytes2 = "Uint8Array"
        $url = "createObjectURL"
        $name = ".download"
        $click = ".click("
        $ms = "msSaveOrOpenBlob"
    condition:
        $blob and any of ($bytes*) and ($ms or ($url and $name and $click))
}

rule password_form
{
    meta:
        points = 8
    strings:
        $form = /<form[^<>]{0,500}action\s*=\s*["']?(https?:)?\/\// nocase
        $field = /type\s*=\s*["']?password/ nocase
    condition:
        $form and $field
}

rule office_auto_macro
{
    // Old Office files (OLE) only: in the newer formats the macro project is compressed inside a zip.
    meta:
        points = 6
    strings:
        $vba = "_VBA_PROJECT" ascii wide
        $run1 = "AutoOpen" ascii wide nocase
        $run2 = "Document_Open" ascii wide nocase
        $run3 = "Workbook_Open" ascii wide nocase
    condition:
        uint32(0) == 0xE011CFD0 and $vba and any of ($run*)
}
