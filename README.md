# Lab 05 — Phishing Email Triage

**Author:** Rakesh Rajbali · **Focus:** Email security / SOC triage · **MITRE ATT&CK:** T1566, T1656

## Objective
Build a Python tool that works like a SOC analyst triaging reported emails. It reads raw `.eml` files, checks email authentication (SPF, DKIM, DMARC) and sender details, inspects links and wording, and gives each email a risk score and a verdict: **CLEAN**, **SUSPICIOUS** or **PHISHING**.

## Environment
| Item | Value |
|---|---|
| Language | Python 3 (standard library `email` parser only) |
| Data | 5 sample emails (2 legitimate, 3 phishing) built by `make_samples.py` |
| Domains | Reserved `.example` / `.test` names and documentation IPs only |

## How to Run
```bash
python3 make_samples.py                         # writes emails/*.eml
python3 triage.py emails --json alerts.json
```
You can point it at any folder of exported `.eml` files.

## Scoring Logic
| Indicator | Points |
|---|---|
| SPF / DKIM fail or missing | +10 each |
| DMARC fail | +15 |
| Reply-To domain ≠ From domain | +15 |
| Return-Path domain ≠ From domain | +5 |
| Brand name (Chase, Microsoft, …) sent from an unrelated domain, including character swaps like `micros0ft` | +20 |
| Executive title on a free-mail address (CEO fraud / BEC) | +20 |
| Link to a raw IP address | +20 |
| Link text shows one domain but the link goes to another | +20 |
| URL shortener hiding the destination | +10 |
| Urgency language ("suspended", "within 24 hours", …) | up to +15 |
| BEC pretext ("gift card", "confidential", …) | up to +20 |
| Double-extension attachment (`.pdf.exe`) | +25 |

**Verdict:** ≥ 50 = PHISHING, 25–49 = SUSPICIOUS, < 25 = CLEAN.

## Results
```
[CLEAN     ] score   0  01_legit_newsletter.eml
[CLEAN     ] score   0  02_legit_receipt.eml
[PHISHING  ] score 135  03_phish_bank.eml       (URGENT: Your account has been suspended ...)
[PHISHING  ] score  50  04_phish_ceo.eml        (Quick favor - gift cards needed today)
[PHISHING  ] score 100  05_phish_microsoft.eml  (Password expires today - action required)
```
The full list of indicators for each email is in `report.txt`. **All 3 phishing emails were caught, and both legitimate emails scored 0.**

## Findings
1. **Credential phishing posing as a bank (score 135).** Every authentication check failed. The visible link says `www.chase.com`, but it actually goes to a raw IP over plain HTTP, and replies are routed to a free-mail address.
2. **CEO fraud / BEC (score 50).** This is the most dangerous one, because it **passes SPF, DKIM and DMARC**: it really was sent from a free-mail provider. Only the context gives it away: an executive title on a personal address, a gift-card request and a request for secrecy. Authentication checks alone would have let it through.
3. **Microsoft 365 password lure (score 100).** The sender domain `micros0ft-support` uses a zero instead of an "o". It also hides the link behind a shortener and includes an `Invoice_Dec.pdf.exe` attachment.

## Recommended Actions
- Block the sending domains and the IP, and search other mailboxes for the same messages, then remove them.
- Enforce DMARC `p=reject` on the organization's own domain, and tag mail from outside the organization.
- Require a phone or in-person check for any request involving payments or gift cards.
- Block double-extension and executable attachments at the mail gateway.

## What I Learned
Email authentication only proves *who sent* a message, not whether the sender can be trusted. The BEC email passed every check and was only caught by looking at the content. Good triage combines technical signals with context.

## Repo Layout
```
make_samples.py   builds the 5 sample emails into emails/
triage.py         triage and scoring tool
report.txt        console report
alerts.json       machine-readable results
```
