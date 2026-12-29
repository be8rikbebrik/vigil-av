// Vigil review rules. A match is evidence for review, never a delete instruction.
rule Vigil_Ransom_Demand {
    strings:
        $lock1 = /your files (have been|are now) encrypted/ nocase ascii wide
        $lock2 = /all (of )?your files are encrypted/ nocase ascii wide
        $pay1 = "bitcoin" nocase ascii wide
        $pay2 = "monero" nocase ascii wide
        $pay3 = ".onion/" nocase ascii wide
        $pay4 = "decryptor" nocase ascii wide
    condition:
        filesize < 2MB and any of ($lock*) and 2 of ($pay*)
}

rule Vigil_Office_AutoStart_Network {
    strings:
        $doc1 = "AutoOpen" nocase ascii wide
        $doc2 = "Document_Open" nocase ascii wide
        $doc3 = "Workbook_Open" nocase ascii wide
        $obj1 = /WScript[.]Shell/ nocase ascii wide
        $obj2 = "XMLHTTP" nocase ascii wide
        $obj3 = /ADODB[.]Stream/ nocase ascii wide
    condition:
        any of ($doc*) and 2 of ($obj*)
}

rule Vigil_Script_Staged_Content {
    strings:
        $obj1 = "ActiveXObject" nocase ascii wide
        $obj2 = "CreateObject" nocase ascii wide
        $net = "XMLHTTP" nocase ascii wide
        $save = /SaveToFile[ (\t]/ nocase ascii wide
        $run = /WScript[.]Shell/ nocase ascii wide
    condition:
        filesize < 4MB and any of ($obj*) and $net and $save and $run
}

rule Vigil_PE_Wallet_And_Browser_Data {
    strings:
        $db1 = "Login Data" ascii wide
        $db2 = "Local State" ascii wide
        $db3 = "Web Data" ascii wide
        $wallet1 = "wallet.dat" nocase ascii wide
        $wallet2 = "Electrum" nocase ascii wide
        $wallet3 = "Exodus" nocase ascii wide
        $api = "CryptUnprotectData" ascii wide
    condition:
        uint16(0) == 0x5a4d and $api and 2 of ($db*) and 2 of ($wallet*)
}

rule Vigil_PDF_Interactive_Embedded {
    strings:
        $header = "%PDF-"
        $js = "/JavaScript"
        $auto = "/OpenAction"
        $launch = "/Launch"
        $embedded = "/EmbeddedFile"
    condition:
        $header at 0 and $auto and $js and ($launch or $embedded)
}

rule Vigil_Archive_External_Template {
    strings:
        $xml = "schemas.openxmlformats.org" nocase
        $type = "attachedTemplate" nocase
        $ext = "TargetMode=\"External\"" nocase
        $link = "https://" nocase
        $plain = "http://" nocase
    condition:
        filesize < 2MB and $xml and $type and $ext and ($link or $plain)
}

rule Vigil_HTA_Network_Shell {
    strings:
        $tag = /<hta:application[ >\t]/ nocase ascii wide
        $network = "XMLHTTP" nocase ascii wide
        $host = /WScript[.]Shell/ nocase ascii wide
    condition:
        all of them
}
