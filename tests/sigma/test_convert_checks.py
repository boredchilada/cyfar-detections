"""The conversion check must fail on the queries that pySigma writes without the field and case fixes in pipelines/.

The broken queries are real converter output from before the fixes.
Run: python3 test_convert_checks.py
"""

from sigma_validate import query_faults, repair_esql

BROKEN = [
    ("path in the file name field", "sentinel-asim-kql",
     "imFileEvent\n| where (TargetFileName contains \"\\\\Temporary ASP.NET Files\\\\\" and TargetFileName endswith \"\\\\PSf.exe\") or TargetFileName contains \"\\\\Temporary ASP.NET Files\\\\stage\\\\loot\\\\\" or TargetFileName endswith \"\\\\Temporary ASP.NET Files\\\\stage\\\\loot\" or TargetFileName endswith \"\\\\PersistMod.dll\" or (TargetFilePath contains \"\\\\Temporary ASP.NET Files\\\\\" and TargetFileName endswith \"\\\\web.config\")"),
    ("case compared by ends_with and like", "elastic-esql",
     "from * metadata _id, _index, _version | where TargetFilename like \"*\\\\Temporary ASP.NET Files\\\\*\" and ends_with(TargetFilename, \"\\\\PSf.exe\") or TargetFilename like \"*\\\\Temporary ASP.NET Files\\\\stage\\\\loot\\\\*\" or ends_with(TargetFilename, \"\\\\Temporary ASP.NET Files\\\\stage\\\\loot\") or ends_with(TargetFilename, \"\\\\PersistMod.dll\") or Image like \"*\\\\Temporary ASP.NET Files\\\\*\" and ends_with(TargetFilename, \"\\\\web.config\")"),
    ("case compared by in", "elastic-esql",
     "from * metadata _id, _index, _version | where QueryName in (\"onetimes.cyou\", \"666111syturs.shop\") or ends_with(QueryName, \".onetimes.cyou\") or ends_with(QueryName, \".666111syturs.shop\")"),
    ("field name with a hyphen", "elastic-eql",
     "any where cs-uri-stem:\"*Reflection.Assembly.Load*\" and cs-uri-stem:\"*(*\""),
    ("writing program in a Splunk file query", "splunk-cim",
     'Filesystem.process_path="*\\\\w3wp.exe" Filesystem.file_path="*.ps1"'),
    ("IIS path in a field that Elastic leaves empty", "elastic-lucene", "url.path:*WriteAllText*"),
    ("only the LIKE backslash is wrong", "elastic-esql", 'from * | where TO_LOWER(a) like "*\\\\temp\\\\*"'),
    ("only the case of the value is wrong", "elastic-esql", 'from * | where ends_with(TO_LOWER(a), "\\\\A.dll")'),
]
CORRECT = [
    ("full path field", "sentinel-asim-kql", 'imFileEvent\n| where TargetFilePath endswith "\\\\PersistMod.dll"'),
    ("bare file name", "sentinel-asim-kql", 'imFileEvent\n| where TargetFileName =~ "a.dll" and TargetFilePath contains "x"'),
    ("lower case on both sides", "elastic-esql", 'from * | where ends_with(TO_LOWER(file.path), "\\\\persistmod.dll") or TO_LOWER(a) in ("b", "c")'),
    ("regular expression keeps its case", "elastic-esql", 'from * | where process.command_line rlike "[A-Z]+"'),
    ("quoted field name", "elastic-eql", 'any where `cs-uri-stem`:"*a-b*"'),
    ("hyphen only in the value", "elastic-eql", 'any where url.original:"*a-b*"'),
    ("file path in a Splunk file query", "splunk-cim", 'Filesystem.file_path="*.ps1"'),
    ("backslash in a LIKE pattern", "elastic-esql", 'from * | where TO_LOWER(a) like "*\\\\\\\\temp\\\\\\\\*"'),
]
# (converter output, repaired query)
REPAIRED = [
    (r'f like "*\\Temp\\*" and ends_with(f, "\\A.DLL")', r'TO_LOWER(f) like "*\\\\temp\\\\*" and ends_with(TO_LOWER(f), "\\a.dll")'),
    (r'`a-b` in ("X", "y") or c=="Z"', r'TO_LOWER(`a-b`) in ("x", "y") or TO_LOWER(c)=="z"'),
    (r'f like "*q\* \"K\"*"', r'TO_LOWER(f) like "*q\\* \"k\"*"'),
    (r'f rlike "[A-Z]\\d" and n==4104', r'f rlike "[A-Z]\\d" and n==4104'),
]

failed = 0
for source, expected in REPAIRED:
    ok = repair_esql(source) == expected
    failed += not ok
    print(f"{'PASS' if ok else 'FAIL'} repaired: {source}")
for expected, cases in ((True, BROKEN), (False, CORRECT)):
    for name, label, query in cases:
        faults = query_faults(label, query)
        ok = bool(faults) == expected
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'} {'rejected' if faults else 'accepted'}: {name} ({label})")
raise SystemExit(1 if failed else 0)
