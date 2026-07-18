rule Anubis_Copy_Test
{
    meta:
        description = "Anubis EDR write/copy detection test marker"
        author = "Anubis EDR"
        severity = "test"

    strings:
        $marker = "ANUBIS_MALWARE_TEST_COPY_ME" ascii wide nocase

    condition:
        $marker
}
