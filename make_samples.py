#!/usr/bin/env python3
"""Writes 5 sample .eml files into ./emails (2 legitimate, 3 phishing). Reserved .example/.test domains only."""
import os
os.makedirs("emails", exist_ok=True)
S = {
"01_legit_newsletter.eml": """From: "St. John's IT" <it-notices@stjohns.example>
Reply-To: it-notices@stjohns.example
Return-Path: <bounce@stjohns.example>
Authentication-Results: mx.stjohns.example; spf=pass smtp.mailfrom=stjohns.example; dkim=pass header.d=stjohns.example; dmarc=pass
Subject: Scheduled maintenance this weekend
Content-Type: text/html

<p>Blackboard will be offline Saturday 2-4 AM. Details: <a href="https://status.stjohns.example/maint">https://status.stjohns.example/maint</a></p>
""",
"02_legit_receipt.eml": """From: "Shop Receipts" <receipts@shop.example>
Return-Path: <mailer@shop.example>
Authentication-Results: mx.example; spf=pass smtp.mailfrom=shop.example; dkim=pass header.d=shop.example; dmarc=pass
Subject: Your order #48213 has shipped
Content-Type: text/html

<p>Track it here: <a href="https://shop.example/track/48213">https://shop.example/track/48213</a></p>
""",
"03_phish_bank.eml": """From: "Chase Security" <alerts@chase-secure-verify.test>
Reply-To: support.team.8812@freemail.test
Return-Path: <x7@bulk-sender.test>
Authentication-Results: mx.example; spf=fail smtp.mailfrom=bulk-sender.test; dkim=none; dmarc=fail
Subject: URGENT: Your account has been suspended - verify within 24 hours
Content-Type: text/html

<p>We detected unusual activity. Your account will be closed immediately unless you verify your identity.</p>
<p><a href="http://192.0.2.44/chase/login.php">https://www.chase.com/verify</a></p>
""",
"04_phish_ceo.eml": """From: "Rakesh Rajbali (CEO)" <rakesh.ceo.office@freemail.test>
Reply-To: rakesh.ceo.office@freemail.test
Return-Path: <rakesh.ceo.office@freemail.test>
Authentication-Results: mx.example; spf=pass smtp.mailfrom=freemail.test; dkim=pass header.d=freemail.test; dmarc=pass
Subject: Quick favor - gift cards needed today
Content-Type: text/plain

Are you at your desk? I need you to buy 5 gift cards for a client urgently. Keep this confidential and send me the codes asap.
""",
"05_phish_microsoft.eml": """From: "Microsoft 365" <no-reply@micros0ft-support.test>
Return-Path: <no-reply@micros0ft-support.test>
Authentication-Results: mx.example; spf=softfail smtp.mailfrom=micros0ft-support.test; dkim=fail header.d=micros0ft-support.test; dmarc=fail
Subject: Password expires today - action required
Content-Type: text/html

<p>Your password will expire. Click below to keep your current password.</p>
<a href="https://bit.ly.test/3xY9q">Keep My Password</a>
<p>Attachment: Invoice_Dec.pdf.exe</p>
""",
}
for n, c in S.items():
    open(os.path.join("emails", n), "w").write(c)
print(f"wrote {len(S)} emails")
