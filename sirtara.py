#!/usr/bin/env python3
"""sir-tara: klasörde sızmış sır (API anahtarı, token, özel anahtar, parola) arar. Değerleri ASLA açık yazdırmaz."""
import argparse
import math
import re
import sys
from pathlib import Path

MAX_FILE = 2_000_000
MAX_FILES = 20_000
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache", "dist", "build", ".idea", ".vscode"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".tar", ".7z", ".exe", ".dll", ".so", ".pyc",
            ".woff", ".woff2", ".ttf", ".mp3", ".mp4", ".bin", ".lock"}
# (ad, seviye, desen, grup) – grup: sır olan yakalama grubu (0 = tüm eşleşme)
RULES = [
    ("Özel anahtar bloğu", "YÜKSEK", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"), 0),
    ("AWS erişim anahtarı", "YÜKSEK", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), 0),
    ("GitHub token", "YÜKSEK", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b"), 0),
    ("Slack token", "YÜKSEK", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), 0),
    ("Stripe canlı anahtar", "YÜKSEK", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}\b"), 0),
    ("Google API anahtarı", "YÜKSEK", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), 0),
    ("Anthropic/OpenAI tarzı API anahtarı", "YÜKSEK", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}\b"), 0),
    ("JWT", "ORTA", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), 0),
    ("URL içinde parola", "YÜKSEK", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:([^\s:/@]{4,})@[^\s/]+"), 1),
    ("Parola/sır ataması", "ORTA",
     re.compile(r"""(?i)\b[\w.-]*(?:pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential)[\w.-]*\s*[:=]\s*["']([^"'\s]{8,})["']"""), 1),
]
PLACEHOLDER = re.compile(r"(?i)^(x+|\*+|\.+|<.*>|\$\{.*\}|\{\{.*\}\}|%\(.*\)s|changeme|change_me|your[_-].*|example.*|dummy.*|test.*|sample.*|placeholder.*|"
                         r"os\.environ.*|getenv.*|none|null|true|false|redacted|secret|password|token)$")

# Rakamsız, tek harf durumlu (NOPASSWD, some_name) değerler sabit/değişken adıdır, sır değil
IDENT = re.compile(r"^(?:[A-Z_]+|[a-z_]+)$")


def entropy(s: str) -> float:
    if not s:
        return 0.0
    return -sum((s.count(c) / len(s)) * math.log2(s.count(c) / len(s)) for c in set(s))


def mask(v: str) -> str:
    """Değerin yalnızca uzunluğunu ve ilk 2 karakterini gösterir; geri kalanı gizlenir."""
    v = "".join(c for c in v if c.isprintable())
    return (v[:2] + "…" if len(v) > 6 else "") + f"[{len(v)} karakter]"


def scan_text(text: str, name: str = "") -> list[tuple[str, int, str, str]]:
    out = []
    for no, line in enumerate(text.splitlines(), 1):
        if len(line) > 5000:
            line = line[:5000]
        if "sirtara:ignore" in line:
            continue
        for rname, lvl, rx, grp in RULES:
            for m in rx.finditer(line):
                val = m.group(grp)
                if grp and (PLACEHOLDER.match(val) or entropy(val) < 2.5 or IDENT.match(val)):
                    continue
                out.append((lvl, no, rname, mask(val) if grp else mask(m.group(0)) if "bloğu" not in rname else "[anahtar bloğu]"))
    return out


def iter_files(root: Path):
    n = 0
    for p in root.rglob("*"):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.is_symlink() or not p.is_file() or p.suffix.lower() in SKIP_EXT:
            continue
        n += 1
        if n > MAX_FILES:
            return
        yield p


def scan_path(root: Path) -> list[tuple[str, str, int, str, str]]:
    res = []
    files = [root] if root.is_file() else iter_files(root)
    for p in files:
        try:
            if p.stat().st_size > MAX_FILE:
                continue
            data = p.read_bytes()
        except OSError:
            continue
        if b"\x00" in data[:2048]:
            continue
        rel = p.name if root.is_file() else str(p.relative_to(root))
        for lvl, no, rname, shown in scan_text(data.decode("utf-8", errors="replace")):
            res.append((lvl, rel, no, rname, shown))
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Sır tarayıcı (değerleri maskeler)")
    ap.add_argument("yol", type=Path)
    a = ap.parse_args(argv)
    if not a.yol.exists():
        print("Hata: yol bulunamadı", file=sys.stderr)
        return 2
    res = scan_path(a.yol)
    order = {"YÜKSEK": 0, "ORTA": 1}
    for lvl, rel, no, rname, shown in sorted(res, key=lambda x: (order[x[0]], x[1], x[2])):
        print(f"[{lvl}] {''.join(c if c.isprintable() else '?' for c in rel)[:120]}:{no}: {rname} {shown}")
    print(f"{len(res)} bulgu." + (" Push etmeden önce temizle!" if res else ""))
    return 1 if res else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
