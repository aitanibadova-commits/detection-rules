/*
    Document-borne loaders: PDF actions and RTF OLE objects.
*/

rule Document_PDF_JavaScript_On_Open
{
    meta:
        description = "PDF that runs JavaScript when opened (OpenAction or AA with a JavaScript action)"
        author = "Maga"
        date = "2026-12-13"
        mitre_attack = "T1204.002"
    strings:
        $open = "/OpenAction"
        $aa = "/AA"
        $js1 = "/JavaScript"
        $js2 = /\/JS\s*[(<]/
    condition:
        uint32(0) == 0x46445025 /* %PDF */ and ($open or $aa) and any of ($js*)
}

rule Document_PDF_Launch_Action
{
    meta:
        description = "PDF with a /Launch action, which starts an external program"
        author = "Maga"
        date = "2026-12-13"
        mitre_attack = "T1204.002"
    strings:
        $launch = /\/Launch\s*\/(F|Win)\b/
        $cmd = /(cmd\.exe|powershell|mshta|\.bat|\.vbs|\.hta)/ nocase
    condition:
        uint32(0) == 0x46445025 and $launch and $cmd
}

rule Document_RTF_Equation_Editor_Object
{
    meta:
        description = "RTF embedding an Equation Editor 3.0 OLE object, the target of CVE-2017-11882 and CVE-2018-0802"
        author = "Maga"
        date = "2026-12-13"
        mitre_attack = "T1203"
    strings:
        $objdata = "\\objdata" nocase
        $class_name = "4571756174696f6e2e33" nocase                  // "Equation.3" as hex text
        $clsid = "02ce020000000000c000000000000046" nocase           // {0002CE02-0000-0000-C000-000000000046}
        $objclass = /\\objclass\s+Equation\.3/ nocase
    condition:
        uint32(0) == 0x74725C7B /* {\rt */ and $objdata and ($class_name or $clsid or $objclass)
}
