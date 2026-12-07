#!/usr/bin/env python3
"""build.py için birim testleri. Çalıştırma: python3 tests/test_build.py"""
import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import build  # noqa: E402

failed = 0


def eq(got, want, name):
    global failed
    if got != want:
        failed += 1
        print("HATA  %s: beklenen=%r gelen=%r" % (name, want, got))
    else:
        print("ok    %s" % name)


E = build.extract
eq(E("evil.example.net", "domains"), "evil.example.net", "düz alan adı")
eq(E("0.0.0.0 evil.example.net", "domains"), "evil.example.net", "hosts biçimi")
eq(E("# yorum", "domains"), None, "yorum satırı")
eq(E("", "domains"), None, "boş satır")
eq(E("*.Evil.Example.NET.", "domains"), "evil.example.net", "joker, büyük harf, sondaki nokta")
eq(E("http://evil.example.net/", "urls"), "evil.example.net", "URL, yalnız kök")
eq(E("https://evil.example.net", "urls"), "evil.example.net", "URL, yolsuz")
eq(E("evil.example.net/odeme/giris.php", "urls"), None, "yollu URL atlanır")
eq(E("http://drive.google.com/file/d/abc", "urls"), None, "meşru sitede yollu kayıt atlanır")
eq(E("evil.example.net:8080", "urls"), "evil.example.net", "port atılır")
eq(E("user@evil.example.net", "urls"), "evil.example.net", "kullanıcı bilgisi atılır")
eq(E("185.10.20.30", "urls"), None, "IP adresi atlanır")
eq(E("185.10.20.30/a", "urls"), None, "yollu IP atlanır")
eq(E("localhost", "domains"), None, "tek etiket atlanır")
eq(E("a b c <script>", "domains"), None, "bozuk satır")
eq(E("evil.example.net?x=1", "urls"), None, "sorgu parametreli kayıt atlanır")
eq(E("xn--80ak6aa92e.com", "domains"), "xn--80ak6aa92e.com", "punycode")
eq(E("a" * 300 + ".com", "domains"), None, "aşırı uzun ad")
eq(E("-bad.example.com", "domains"), None, "tireyle başlayan etiket")

S = build.is_safe
P = build.safe_parents()
eq(S("google.com"), True, "güvenli ağaç: kendisi")
eq(S("sites.google.com"), True, "güvenli ağaç: alt alan adı")
eq(S("turkiye.gov.tr"), True, "güvenli ağaç: e-Devlet")
eq(S("sahte.gov.tr"), True, "gov.tr altı engellenmez")
eq(S("github.io"), True, "barındırma: kendisi güvenli")
eq(S("kotu.github.io"), False, "barındırma: alt alan adı engellenebilir")
eq(S("google.com.evil.example.net"), False, "güvenli adı taklit eden alt alan adı")
eq(S("evil.example.net"), False, "sıradan alan adı")
eq(build.is_parent_of_safe("com.tr", P), True, "sonek: com.tr")
eq(build.is_parent_of_safe("gov.tr", P), True, "sonek: gov.tr")
eq(build.is_parent_of_safe("evil.example.net", P), False, "sonek değil")

with tempfile.TemporaryDirectory() as d:
    p = os.path.join(d, "t.bwl")
    n = build.write_bwl(p, {"b.example.net", "a.example.net", "a.example.net"})
    raw = open(p, "rb").read()
    eq(n, 2, "tekrarlar tek sayılır")
    eq(raw[:4], b"BWL1", "sihirli başlık")
    eq(struct.unpack(">I", raw[4:8])[0], 2, "kayıt sayısı")
    eq(len(raw), 8 + 16, "dosya boyutu")
    eq(raw[8:16] < raw[16:24], True, "işaretsiz sıralı")
    eq(build.domain_hash("a.example.net") in (raw[8:16], raw[16:24]), True, "özet dosyada")

if failed:
    print("%d test başarısız" % failed)
    sys.exit(1)
print("Tüm testler geçti")
