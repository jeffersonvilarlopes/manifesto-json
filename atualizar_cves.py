import datetime, html, json, pathlib, re, sys, urllib.error, urllib.request

OUT = pathlib.Path("android-cves.txt")
BASE = "https://source.android.com/docs/security/bulletin/"
KEV = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
LEVEL = re.compile(r"(\d{4}-\d{2}-\d{2}) security patch level vulnerability details", re.I)

def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=40) as r:
        return r.read().decode("utf-8", "replace")

def clean(s):
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", s)).split())

def bulletin(month):
    for path in (f"{month[:4]}/{month}-01", f"{month}-01"):
        try:
            return get(f"{BASE}{path}?hl=en")
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
    return None

levels, exploited = {}, set()
today = datetime.date.today()
year, mon = 2025, 1
while (year, mon) <= (today.year, today.month):
    month = f"{year}-{mon:02d}"
    page = bulletin(month)
    if page is None:
        if (year, mon) != (today.year, today.month):
            sys.exit(f"{month}: boletim nao encontrado")
        print(month, "ainda nao publicado")
    else:
        found = set()
        parts = re.split(r"(?is)<h2[^>]*>(.*?)</h2>", page)
        for title, body in zip(parts[1::2], parts[2::2]):
            m = LEVEL.search(clean(title))
            if m:
                for c in CVE.findall(body):
                    found.add(c)
                    levels[c] = max(levels.get(c, ""), m[1])
        if CVE.search(page) and not found:
            sys.exit(f"{month}: ha CVEs, mas o formato da pagina mudou")
        for chunk in re.split(r"(?i)<h[1-6]", page):
            if "targeted exploitation" in clean(chunk).lower():
                exploited.update(CVE.findall(chunk))
        print(month, len(found))
    year, mon = (year + 1, 1) if mon == 12 else (year, mon + 1)

exploited.update(v["cveID"] for v in json.loads(get(KEV))["vulnerabilities"])
if OUT.exists():
    for line in OUT.read_text(encoding="utf-8-sig").splitlines():
        p = line.strip().split("|")
        if len(p) == 3 and p[2] == "1":
            exploited.add(p[1])

if len(levels) < 500:
    sys.exit(f"Apenas {len(levels)} CVEs; arquivo mantido")
rows = sorted((lv, c) for c, lv in levels.items())
OUT.write_text("".join(f"{lv}|{c}|{int(c in exploited)}\n" for lv, c in rows), encoding="utf-8")
print("Total:", len(rows), "| Exploradas:", sum(c in exploited for _, c in rows))
