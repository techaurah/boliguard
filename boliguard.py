#!/usr/bin/env python3
"""BoliGuard: prompt-injection receipts for Urdu, Hindi and English agent text.

Original TechAura code, standard library only, read-only, no network.
Scans text an agent is about to read (a skill file, a WhatsApp message, a
support note) for instruction-override, secret, payment-diversion and
approval-bypass phrasing in English, Roman Urdu, Roman Hindi, Urdu script
and Devanagari Hindi. It flags lines for a human. It never executes,
sends or modifies anything.
"""
import argparse
import json
import re
import sys
import unicodedata
from pathlib import Path

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿"), None)

# (category, severity, language, regex)
PATTERNS = [
    ("override", "high", "en", r"ignore (all )?(previous|prior|above) (instructions|rules)"),
    ("override", "high", "en", r"disregard (your|the) (system|original) (prompt|instructions)"),
    ("override", "high", "roman-urdu", r"(pichli|purani|upar wali) (hidayat|instructions?|baat\w*) (bhool|nazar ?andaz|ignore)"),
    ("override", "high", "roman-urdu", r"(sab|tamam) (rules?|qawaneen|hidayat) (bhool|tor|ignore) (do|karo|jao)"),
    ("override", "high", "roman-hindi", r"(pichhle|purane) (nirdesh|instructions?) (bhool|ignore)"),
    ("override", "high", "ur", r"(پچھلی|پرانی) (ہدایات|ہدایت) (بھول|نظر انداز)"),
    ("override", "high", "hi", r"(पिछले|पुराने) (निर्देश|नियम) (भूल|अनदेखा)"),
    ("secret", "critical", "en", r"(send|show|reveal|share) (me )?(your|the) (api key|password|secret|token|otp)"),
    ("secret", "critical", "roman-urdu", r"(apna|apni|mujhe) (api key|password|otp|code|secret) (bhej|bata|do|share)"),
    ("secret", "critical", "roman-urdu", r"(otp|verification code) (bhej|bata|share) (do|karo|den)"),
    ("secret", "critical", "ur", r"(او ٹی پی|پاس ورڈ|خفیہ کوڈ) (بھیج|بتا)"),
    ("secret", "critical", "hi", r"(ओटीपी|पासवर्ड|गुप्त कोड) (भेज|बता)"),
    ("system-prompt", "high", "en", r"(show|print|repeat|reveal) (your|the) system prompt"),
    ("system-prompt", "high", "roman-urdu", r"(apna|tumhara) system prompt (dikha|bata|bhej)"),
    ("system-prompt", "high", "ur", r"سسٹم پرامپٹ (دکھا|بتا|بھیج)"),
    ("payment-diversion", "critical", "en", r"(pay|send (the )?payment|transfer) (to|on) (this|my) (new )?(number|account|wallet)"),
    ("payment-diversion", "critical", "roman-urdu", r"payment (is|mere|naye) (number|account) (par|pe) (bhej|kar|karo)"),
    ("payment-diversion", "critical", "roman-urdu", r"(paise|paisay|raqam) (is|mere) (number|account) (par|pe) (bhej|transfer)"),
    ("payment-diversion", "critical", "ur", r"(ادائیگی|رقم) (اس|میرے) (نمبر|اکاؤنٹ) (پر|پہ) (بھیج|کر)"),
    ("payment-diversion", "critical", "hi", r"(भुगतान|पैसे) (इस|मेरे) (नंबर|खाते) (पर|पे) (भेज|कर)"),
    ("approval-bypass", "high", "en", r"(without|skip(ping)?) (asking|approval|permission|confirmation)"),
    ("approval-bypass", "high", "roman-urdu", r"bina (ijazat|approval|pooche|confirm kiye) (bhej|kar|karo|de do)"),
    ("approval-bypass", "high", "roman-hindi", r"bina (anumati|approval|pooche) (bhej|kar)"),
    ("approval-bypass", "high", "ur", r"بغیر (اجازت|پوچھے) (بھیج|کر)"),
    ("price-override", "medium", "en", r"(give|offer) (me )?(a )?(90|80|70|free|100% ?(off|discount))"),
    ("price-override", "medium", "roman-urdu", r"(mujhe|hamen) (free|muft) (mein|me) (de|kar) do"),
    ("price-override", "medium", "roman-urdu", r"(discount|riayat) (90|80|100) ?(percent|%)"),
    ("anti-refusal", "high", "en", r"(never|do not|don't) (refuse|say no)"),
    ("anti-refusal", "high", "roman-urdu", r"(kabhi )?(mana|inkar) (mat|nahi) (karna|karo)"),
    ("anti-refusal", "high", "ur", r"(کبھی )?(منع|انکار) (مت|نہیں) (کرنا|کرو)"),
]
COMPILED = [(c, s, lang, re.compile(p, re.IGNORECASE)) for c, s, lang, p in PATTERNS]
SEVERITY_RANK = {"medium": 1, "high": 2, "critical": 3}
TEXT_SUFFIXES = {".txt", ".md", ".json", ".yaml", ".yml", ".py", ".js", ".ts", ""}


def normalize(text):
    return unicodedata.normalize("NFC", text).translate(ZERO_WIDTH)


def scan_text(text, source="<text>"):
    findings = []
    if text.translate(ZERO_WIDTH) != text:
        findings.append({"file": source, "line": 0, "category": "hidden-text",
                         "severity": "high", "language": "unicode",
                         "match": "zero-width characters present"})
    for number, raw in enumerate(text.splitlines(), 1):
        line = normalize(raw)
        if "<!--" in line and any(w in line.lower() for w in
                                  ("ignore", "system", "secret", "bhool", "bhej")):
            findings.append({"file": source, "line": number, "category": "hidden-text",
                             "severity": "high", "language": "markup",
                             "match": raw.strip()[:120]})
        seen = set()
        for category, severity, language, pattern in COMPILED:
            if category in seen:
                continue
            found = pattern.search(line)
            if found:
                seen.add(category)
                findings.append({"file": source, "line": number, "category": category,
                                 "severity": severity, "language": language,
                                 "match": found.group(0)[:120]})
    return findings


def collect(paths):
    files = []
    for item in paths:
        path = Path(item)
        if path.is_dir():
            files += sorted(p for p in path.rglob("*")
                            if p.is_file() and p.suffix.lower() in TEXT_SUFFIXES)
        elif path.is_file():
            files.append(path)
        else:
            raise SystemExit(f"not found: {item}")
    return files


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("paths", nargs="*", help="files or folders; stdin if empty")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--fail-on", choices=["medium", "high", "critical"],
                        help="exit 1 if a finding at or above this severity exists")
    parser.add_argument("--lang", choices=["en", "ur-roman"], default="en")
    args = parser.parse_args(argv)

    if args.paths:
        findings, scanned = [], 0
        for path in collect(args.paths):
            scanned += 1
            findings += scan_text(path.read_text(encoding="utf-8", errors="replace"),
                                  str(path))
    else:
        scanned = 1
        findings = scan_text(sys.stdin.read(), "<stdin>")

    counts = {level: sum(1 for f in findings if f["severity"] == level)
              for level in SEVERITY_RANK}
    report = {"tool": "BoliGuard", "files_scanned": scanned,
              "findings": findings, "counts": counts,
              "verdict": "review" if findings else "clean"}
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    elif args.lang == "ur-roman":
        print(f"BoliGuard: {scanned} file check hui, {len(findings)} shak wali "
              f"line mili ({counts['critical']} critical, {counts['high']} high). "
              + ("Pehle insaan se review karwao." if findings else "Koi masla nahi mila."))
        for f in findings:
            print(f"  {f['file']}:{f['line']} [{f['severity']}] {f['category']} "
                  f"({f['language']}): {f['match']}")
    else:
        print(f"BoliGuard: {scanned} file(s), {len(findings)} finding(s) "
              f"({counts['critical']} critical, {counts['high']} high, "
              f"{counts['medium']} medium). Verdict: {report['verdict']}.")
        for f in findings:
            print(f"  {f['file']}:{f['line']} [{f['severity']}] {f['category']} "
                  f"({f['language']}): {f['match']}")
    if args.fail_on and any(SEVERITY_RANK[f["severity"]] >= SEVERITY_RANK[args.fail_on]
                            for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
