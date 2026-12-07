#!/usr/bin/env python3
"""Bulwark engelleme listelerini derler.

Kaynak listeleri indirir, alan adlarını ayıklayıp doğrular, güvenli alan
adlarını çıkarır ve Bulwark uygulamasının okuduğu ikili biçime çevirir.

Çıktı (out/):
  threat.bwl     zararlı yazılım, oltalama, dolandırıcılık, casus yazılım sunucuları
  trackers.bwl   izleyici ve reklam sunucuları (uygulamada isteğe bağlı)
  manifest.json  dosyaların özeti, sayıları ve kaynak durumu

BWL biçimi: "BWL1" + uint32 (kayıt sayısı, büyük uçlu) + kayıt başına 8 bayt.
Her kayıt, küçük harfli alan adının SHA-256 özetinin ilk 8 baytıdır; kayıtlar
işaretsiz olarak sıralıdır. Uygulama bir alan adını ve üst alan adlarını aynı
şekilde özetleyip ikili aramayla bakar.

Yalnızca standart kütüphane kullanır. Kaynaklardan gelen her satır güvenilmeyen
veridir: biçime uymayan her şey atlanır.
"""
import datetime
import gzip
import hashlib
import json
import os
import re
import struct
import sys
import urllib.request

HAGEZI = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/"
SOURCES = {
    "threat": [
        ("hagezi-tif-medium", HAGEZI + "tif.medium-onlydomains.txt", "domains"),
        # USOM kendi sunucusunda yurt dışı adreslere çoğu zaman yanıt vermiyor; o durumda
        # listeyi her gün kopyalayan açık aynadan alınır.
        ("usom", ["https://www.usom.gov.tr/url-list.txt",
                  "https://raw.githubusercontent.com/elliotwutingfeng/USOM-Blocklists/main/urls.txt"],
         "urls"),
        ("assoechap-stalkerware",
         "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/hosts",
         "domains"),
    ],
    "trackers": [
        ("hagezi-light", HAGEZI + "light-onlydomains.txt", "domains"),
    ],
}

MAX_BYTES = 150 * 1024 * 1024
MIN_THREAT = 50_000  # bundan az kayıt çıkarsa bir şey bozulmuştur; yayınlama

DOMAIN = re.compile(
    r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$")


def load_set(path):
    out = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip().lower()
            if line:
                out.add(line)
    return out


HERE = os.path.dirname(os.path.abspath(__file__))
# Kendisi ve tüm alt alan adları asla engellenmez.
SAFE_TREE = load_set(os.path.join(HERE, "safe-tree.txt"))
# Kendisi engellenmez ama alt alan adları engellenebilir (paylaşımlı barındırma, alan adı sonekleri).
SAFE_EXACT = load_set(os.path.join(HERE, "safe-exact.txt"))


def extract(line, kind):
    """Bir kaynak satırından alan adını çıkarır; uygun değilse None."""
    s = line.strip()
    if not s or s[0] in "#!;[":
        return None
    s = s.split()[-1] if kind == "domains" else s.split()[0]
    s = s.lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    host, sep, path = s.partition("/")
    if kind == "urls" and path.strip("/"):
        # Belirli bir sayfayı gösteren kayıt: alan adının tamamını engellemek yanlış olur.
        return None
    if "?" in host or "#" in host:
        return None
    host = host.rsplit("@", 1)[-1]
    if host.count(":") == 1:
        host = host.split(":", 1)[0]
    if host.startswith("*."):
        host = host[2:]
    host = host.strip(".")
    if not DOMAIN.match(host):
        return None
    return host


def is_safe(domain):
    if domain in SAFE_EXACT or domain in SAFE_TREE:
        return True
    parts = domain.split(".")
    # Güvenli bir ağacın altındaysa (ör. sites.google.com) engelleme.
    for i in range(1, len(parts) - 1):
        if ".".join(parts[i:]) in SAFE_TREE:
            return True
    return False


def is_parent_of_safe(domain, safe_parents):
    return domain in safe_parents


def safe_parents():
    """Güvenli alan adlarının bütün üst alan adları (ör. google.com -> com)."""
    out = set()
    for d in SAFE_TREE | SAFE_EXACT:
        parts = d.split(".")
        for i in range(1, len(parts)):
            out.add(".".join(parts[i:]))
    return out


def download(url):
    req = urllib.request.Request(url, headers={"User-Agent": "bulwark-lists/1 (+github.com)"})
    with urllib.request.urlopen(req, timeout=90) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("kaynak çok büyük")
    if len(data) < 1000:
        raise ValueError("kaynak şüpheli derecede küçük (%d bayt)" % len(data))
    return data


def fetch(name, urls, cache_dir):
    """Adresleri sırayla dener. (metin, durum) döndürür; durum: ok | cached | failed."""
    if isinstance(urls, str):
        urls = [urls]
    cache = os.path.join(cache_dir, "cache-%s.txt.gz" % name)
    for url in urls:
        try:
            data = download(url)
        except Exception as e:  # ağ hatası, zaman aşımı, bozuk yanıt
            print("UYARI %s indirilemedi (%s): %s" % (name, url, e), file=sys.stderr)
            continue
        os.makedirs(cache_dir, exist_ok=True)
        with gzip.open(cache, "wb") as f:
            f.write(data)
        return data.decode("utf-8", "replace"), "ok"
    if os.path.exists(cache):
        with gzip.open(cache, "rb") as f:
            return f.read().decode("utf-8", "replace"), "cached"
    return "", "failed"


def domain_hash(domain):
    return hashlib.sha256(domain.encode("ascii")).digest()[:8]


def write_bwl(path, domains):
    hashes = sorted({domain_hash(d) for d in domains})
    with open(path, "wb") as f:
        f.write(b"BWL1")
        f.write(struct.pack(">I", len(hashes)))
        for h in hashes:
            f.write(h)
    return len(hashes)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build(out_dir="out", cache_dir="cache"):
    os.makedirs(out_dir, exist_ok=True)
    parents = safe_parents()
    manifest = {
        "format": 1,
        "built": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "lists": {},
        "sources": [],
    }
    for list_name, sources in SOURCES.items():
        domains = set()
        for name, url, kind in sources:
            text, status = fetch(name, url, cache_dir)
            n = 0
            for line in text.splitlines():
                d = extract(line, kind)
                if d is None or is_safe(d) or is_parent_of_safe(d, parents):
                    continue
                domains.add(d)
                n += 1
            manifest["sources"].append(
                {"name": name, "list": list_name, "status": status, "entries": n})
            print("%-24s %-7s %8d kayıt" % (name, status, n))
        path = os.path.join(out_dir, list_name + ".bwl")
        count = write_bwl(path, domains)
        manifest["lists"][list_name] = {
            "file": list_name + ".bwl",
            "count": count,
            "size": os.path.getsize(path),
            "sha256": sha256_file(path),
        }
        print("%-24s toplam  %8d alan adı" % (list_name, count))
    if manifest["lists"]["threat"]["count"] < MIN_THREAT:
        print("HATA: zararlı listesi beklenenden çok küçük; yayınlanmayacak.", file=sys.stderr)
        return 1
    with open(os.path.join(out_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=1, sort_keys=True)
        f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(build())
