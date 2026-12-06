#!/usr/bin/env python3
"""
Phishing email triage tool (MITRE ATT&CK T1566 Phishing, T1656 Impersonation).

Scores each .eml on header authentication, sender mismatches, lookalike domains,
deceptive links and social-engineering language, then gives a verdict.
Usage: python3 triage.py emails/ --json alerts.json
"""
import argparse, email, json, os, re
from email import policy
from urllib.parse import urlparse

BRANDS = ["chase", "microsoft", "paypal", "apple", "amazon", "google", "netflix", "bankofamerica"]
FREEMAIL = ("gmail", "yahoo", "outlook", "freemail")
URGENCY = ["urgent", "immediately", "suspended", "verify", "within 24 hours", "expire", "asap", "action required"]
PRETEXT = ["gift card", "wire transfer", "confidential", "are you at your desk", "codes"]
SHORTENERS = ("bit.ly", "tinyurl", "t.co", "goo.gl")
SUBS = str.maketrans("0135", "oies")


def domain(addr):
    m = re.search(r"@([\w.-]+)", addr or "")
    return m.group(1).lower() if m else ""


def analyze(path):
    msg = email.message_from_file(open(path), policy=policy.default)
    frm, reply, ret = str(msg["From"] or ""), str(msg["Reply-To"] or ""), str(msg["Return-Path"] or "")
    auth = str(msg["Authentication-Results"] or "").lower()
    body = msg.get_body(preferencelist=("html", "plain")).get_content()
    text = (str(msg["Subject"]) + " " + body).lower()
    fd = domain(frm); score, hits = 0, []

    def hit(pts, why):
        nonlocal score; score += pts; hits.append(f"+{pts} {why}")

    for k in ("spf", "dkim", "dmarc"):
        m = re.search(k + r"=(\w+)", auth)
        if m and m.group(1) in ("fail", "softfail", "none"):
            hit(15 if k == "dmarc" else 10, f"{k.upper()} {m.group(1)}")
    if domain(reply) and domain(reply) != fd: hit(15, f"Reply-To domain {domain(reply)} differs from From {fd}")
    if domain(ret) and domain(ret) != fd: hit(5, f"Return-Path domain {domain(ret)} differs from From")
    display = frm.split("<")[0].lower()
    norm = fd.translate(SUBS)
    for b in BRANDS:
        if b in display.replace(" ", "") or b in norm:
            if not fd.startswith(b + ".") and not fd.endswith("." + b + ".com"):
                hit(20, f"impersonates brand '{b}' from unrelated domain {fd}" + (" (character substitution)" if norm != fd else ""))
            break
    if any(f in fd for f in FREEMAIL) and re.search(r"ceo|president|director|finance", display):
        hit(20, "executive title on a free-mail address")
    for href, label in re.findall(r'<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', body, re.S | re.I):
        host = urlparse(href).hostname or ""
        if re.fullmatch(r"[\d.]+", host): hit(20, f"link points to raw IP {host}")
        if any(host.startswith(s) for s in SHORTENERS): hit(10, f"URL shortener hides destination ({host})")
        lh = urlparse(label.strip()).hostname if label.strip().startswith("http") else None
        if lh and lh != host: hit(20, f"link text shows {lh} but goes to {host}")
        if href.startswith("http://"): hit(5, "unencrypted http link")
    u = [w for w in URGENCY if w in text]
    if u: hit(min(15, 5 * len(u)), f"urgency language: {', '.join(u)}")
    p = [w for w in PRETEXT if w in text]
    if p: hit(min(20, 7 * len(p)), f"BEC pretext: {', '.join(p)}")
    if re.search(r"\.(pdf|docx?|xlsx?)\.(exe|scr|js|vbs)\b", body, re.I): hit(25, "double-extension executable attachment")
    verdict = "PHISHING" if score >= 50 else "SUSPICIOUS" if score >= 25 else "CLEAN"
    return dict(file=os.path.basename(path), subject=str(msg["Subject"]), sender=frm, score=score, verdict=verdict, indicators=hits)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("folder"); ap.add_argument("--json"); a = ap.parse_args()
    res = [analyze(os.path.join(a.folder, f)) for f in sorted(os.listdir(a.folder)) if f.endswith(".eml")]
    print(f"== Phishing Triage: {len(res)} emails\n")
    for r in res:
        print(f"[{r['verdict']:<10}] score {r['score']:>3}  {r['file']}  ({r['subject']})")
        for i in r["indicators"]: print(f"      {i}")
    if a.json: json.dump(res, open(a.json, "w"), indent=2)


if __name__ == "__main__":
    main()
