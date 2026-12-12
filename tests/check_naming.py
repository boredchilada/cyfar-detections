"""Check every rule and script in this repository against README.md -> Rule naming.

One pattern for every artifact: CYFAR, a category from CATEGORIES, then the subject.
Every artifact links its engagement's actor page (actors/<slug>.md, which must exist).

Suricata: msg "CYFAR <CATEGORY> <subject>"; reference:url to the actor page;
          metadata created_at and updated_at as YYYY_MM_DD; msg unique.
YARA:     rule name CYFAR_<CATEGORY>_<Subject>; meta author "Cyfar", category from YARA_CATEGORIES,
          date YYYY-MM-DD, reference https URL of the actor page (yara/misc/: the yara/misc/README.md URL).
Sigma:    title "CYFAR <CATEGORY> <subject>"; author Cyfar; id UUID; date YYYY-MM-DD;
          references include the actor page.
Semgrep:  .yml in semgrep/ or semgrep/misc/; id CYFAR_<CATEGORY>_<Subject>, unique; severity ERROR, WARNING or INFO; metadata author Cyfar,
          date YYYY-MM-DD, reference the actor page (semgrep/misc/: the semgrep/misc/README.md URL).
Host:     .sh or .ps1; first comment line (after an optional shebang) "# CYFAR HUNTING <subject>", next line the actor page URL.

Exit 1 on any violation.
"""

import glob
import os
import re
import sys

import yaml

ROOT = os.environ.get("RULES_ROOT", os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
CATEGORIES = ("EXPLOIT", "MALWARE", "C2", "ATTACK", "POLICY", "HUNTING")
CAT = "|".join(CATEGORIES)
ACTOR_URL = re.compile(r"github\.com/boredchilada/cyfar-detections/blob/main/actors/([a-z0-9-]+)\.md")
MISC_URL = "https://github.com/boredchilada/cyfar-detections/blob/main/yara/misc/README.md"
SEMGREP_MISC_URL = "https://github.com/boredchilada/cyfar-detections/blob/main/semgrep/misc/README.md"
YARA_CATEGORIES = ("info", "technique", "exploit", "tool", "malware")
PRIVATE = re.compile(r"code\.cyfar\.ca|\b10\.\d+\.\d+\.\d+\b|\b192\.168\.\d+\.\d+\b|\b172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+\b")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

errors = []


def fail(path, message):
    errors.append(f"{os.path.relpath(path, ROOT)}: {message}")


def check_actor(path, label, text):
    match = ACTOR_URL.search(text or "")
    if not match:
        fail(path, f"{label}: must link its actor page (github.com/boredchilada/cyfar-detections/blob/main/actors/<slug>.md)")
    elif not os.path.exists(os.path.join(ROOT, "actors", match.group(1) + ".md")):
        fail(path, f"{label}: actor page actors/{match.group(1)}.md does not exist")
    if PRIVATE.search(text or ""):
        fail(path, f"{label}: private host or address")


def check_suricata():
    seen = {}
    for path in sorted(glob.glob(os.path.join(ROOT, "suricata", "*.rules"))):
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                sid = re.search(r"\bsid:(\d+);", line)
                msg = re.search(r'\bmsg:"([^"]*)";', line)
                label = f"sid {sid.group(1)}" if sid else "rule without sid"
                if not sid or not msg:
                    fail(path, f"{label}: missing sid or msg")
                    continue
                name = msg.group(1)
                if not re.match(rf"CYFAR (?:{CAT}) \S", name):
                    fail(path, f"{label}: msg must start 'CYFAR <{CAT}> ': {name}")
                if name in seen:
                    fail(path, f"{label}: msg duplicates sid {seen[name]}: {name}")
                seen[name] = sid.group(1)
                meta = re.search(r"\bmetadata:([^;]*);", line)
                fields = {}
                for item in (meta.group(1).split(",") if meta else []):
                    key, _, value = item.strip().partition(" ")
                    fields[key] = value.strip()
                for key in ("created_at", "updated_at"):
                    if not re.fullmatch(r"\d{4}_\d{2}_\d{2}", fields.get(key, "")):
                        fail(path, f"{label}: metadata {key} must be YYYY_MM_DD")
                refs = " ".join(re.findall(r"\breference:url,([^;]*);", line))
                check_actor(path, label, refs + " " + name + " " + (meta.group(1) if meta else ""))


def check_yara():
    yara_root = os.path.join(ROOT, "yara")
    paths = sorted(
        glob.glob(os.path.join(yara_root, "**", "*.yar"), recursive=True)
        + glob.glob(os.path.join(yara_root, "**", "*.yara"), recursive=True)
    )
    misc_dir = os.path.join(yara_root, "misc")
    misc_readme = ""
    if os.path.exists(os.path.join(misc_dir, "README.md")):
        with open(os.path.join(misc_dir, "README.md"), encoding="utf-8") as handle:
            misc_readme = handle.read()
    for path in paths:
        folder = os.path.dirname(path)
        if folder not in (yara_root, misc_dir):
            fail(path, "YARA files belong in yara/ or yara/misc/")
        in_misc = folder == misc_dir
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        blocks = re.split(r"^rule\s+", text, flags=re.M)[1:]
        for block in blocks:
            name = re.match(r"([A-Za-z0-9_]+)", block).group(1)
            meta = block.split("strings:")[0].split("condition:")[0]
            if not re.fullmatch(rf"CYFAR_(?:{CAT})_[A-Za-z0-9]+(?:_[A-Za-z0-9]+)*", name):
                fail(path, f"rule {name}: name must be CYFAR_<{CAT}>_<Subject>")
            values = dict(re.findall(r'^\s*(\w+)\s*=\s*"([^"]*)"', meta, re.M))
            if values.get("author") != "Cyfar":
                fail(path, f"rule {name}: meta author must be \"Cyfar\"")
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", values.get("date", "")):
                fail(path, f"rule {name}: meta date must be YYYY-MM-DD")
            # AssemblyLine weights a YARA hit by this meta; without it a hit may count as info (1 point)
            if values.get("category") not in YARA_CATEGORIES:
                fail(path, f"rule {name}: meta category must be one of {', '.join(YARA_CATEGORIES)}")
            if PRIVATE.search(block):
                fail(path, f"rule {name}: private host or address")
            if in_misc:
                if values.get("reference") != MISC_URL:
                    fail(path, f"rule {name}: meta reference must be {MISC_URL}")
                if f"### {name}\n" not in misc_readme:
                    fail(path, f"rule {name}: yara/misc/README.md needs a '### {name}' section")
            else:
                check_actor(path, f"rule {name}", values.get("reference", "") + " " + meta)


def check_sigma():
    for path in sorted(glob.glob(os.path.join(ROOT, "sigma", "*.yml"))):
        with open(path, encoding="utf-8") as handle:
            rule = yaml.safe_load(handle)
        title = rule.get("title", "")
        if not re.match(rf"CYFAR (?:{CAT}) \S", title):
            fail(path, f"title must start 'CYFAR <{CAT}> ': {title}")
        if rule.get("author") != "Cyfar":
            fail(path, "author must be Cyfar")
        if not UUID.match(str(rule.get("id", ""))):
            fail(path, "id must be a UUID")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(rule.get("date", ""))):
            fail(path, "date must be YYYY-MM-DD")
        check_actor(path, "references", " ".join(str(r) for r in rule.get("references") or []))


def check_semgrep():
    semgrep_root = os.path.join(ROOT, "semgrep")
    misc_root = os.path.join(semgrep_root, "misc")
    misc_readme_path = os.path.join(misc_root, "README.md")
    misc_readme = open(misc_readme_path, encoding="utf-8").read() if os.path.exists(misc_readme_path) else ""
    seen = {}
    paths = sorted(
        glob.glob(os.path.join(semgrep_root, "**", "*.yml"), recursive=True)
        + glob.glob(os.path.join(semgrep_root, "**", "*.yaml"), recursive=True)
    )
    for path in paths:
        if path.endswith(".yaml"):
            fail(path, "Semgrep rule files use the .yml extension")
        if os.path.dirname(path) not in (semgrep_root, misc_root):
            fail(path, "Semgrep rules belong in semgrep/ or semgrep/misc/")
        with open(path, encoding="utf-8") as handle:
            document = yaml.safe_load(handle) or {}
        if not isinstance(document, dict):
            fail(path, "top level must be a mapping with a rules list")
            continue
        rules = document.get("rules") or []
        if not rules:
            fail(path, "no rules")
        for rule in rules:
            name = str(rule.get("id", ""))
            label = f"rule {name}"
            if not re.fullmatch(rf"CYFAR_(?:{CAT})_[A-Za-z0-9_]+", name):
                fail(path, f"{label}: id must be CYFAR_<{CAT}>_<Subject>")
            if name in seen:
                fail(path, f"{label}: id also used in {seen[name]}")
            seen[name] = os.path.relpath(path, ROOT)
            if rule.get("severity") not in ("ERROR", "WARNING", "INFO"):
                fail(path, f"{label}: severity must be ERROR, WARNING or INFO")
            meta = rule.get("metadata") or {}
            if meta.get("author") != "Cyfar":
                fail(path, f"{label}: metadata author must be Cyfar")
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(meta.get("date", ""))):
                fail(path, f"{label}: metadata date must be YYYY-MM-DD")
            if PRIVATE.search(yaml.safe_dump(rule)):
                fail(path, f"{label}: private host or address")
            if os.path.dirname(path) == misc_root:
                if meta.get("reference") != SEMGREP_MISC_URL:
                    fail(path, f"{label}: metadata reference must be {SEMGREP_MISC_URL}")
                if f"### {name}\n" not in misc_readme:
                    fail(path, f"{label}: semgrep/misc/README.md needs a '### {name}' section")
            else:
                check_actor(path, label, str(meta.get("reference", "")))


def check_host():
    for path in sorted(glob.glob(os.path.join(ROOT, "host", "*.sh")) + glob.glob(os.path.join(ROOT, "host", "*.ps1"))):
        with open(path, encoding="utf-8") as handle:
            head = [handle.readline().rstrip("\r\n") for _ in range(3)]
        if head[0].startswith("#!"):
            head = head[1:]
        if not re.match(r"# CYFAR HUNTING \S", head[0]):
            fail(path, f"first comment line must be '# CYFAR HUNTING <subject>': {head[0]}")
        check_actor(path, "line after the name", head[1])


check_suricata()
check_yara()
check_sigma()
check_semgrep()
check_host()
for error in errors:
    print(f"FAIL {error}")
print(f"\nRESULT: {len(errors)} naming violations")
sys.exit(1 if errors else 0)
