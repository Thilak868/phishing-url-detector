"""
Generate a synthetic training dataset for phishing URL detection.
In production, replace with real datasets from:
- https://www.kaggle.com/datasets/taruntiwarihp/phishing-site-urls
- https://archive.ics.uci.edu/ml/datasets/phishing+websites
"""

import csv
import random

LEGITIMATE = [
    "https://www.google.com/search?q=python",
    "https://github.com/torvalds/linux",
    "https://stackoverflow.com/questions/tagged/python",
    "https://docs.python.org/3/library/re.html",
    "https://en.wikipedia.org/wiki/Machine_learning",
    "https://www.amazon.com/dp/B08N5WRWNW",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://www.reddit.com/r/programming",
    "https://twitter.com/github",
    "https://www.linkedin.com/in/example",
    "https://www.microsoft.com/en-us/windows",
    "https://apple.com/iphone",
    "https://www.nytimes.com/section/technology",
    "https://medium.com/towards-data-science",
    "https://www.coursera.org/learn/machine-learning",
    "https://www.kaggle.com/competitions",
    "https://flask.palletsprojects.com/en/2.3.x/",
    "https://scikit-learn.org/stable/modules/tree.html",
    "https://numpy.org/doc/stable/reference/",
    "https://pandas.pydata.org/docs/reference/",
    "https://www.cloudflare.com/learning/security/",
    "https://developer.mozilla.org/en-US/docs/Web",
    "https://www.w3schools.com/python/",
    "https://realpython.com/python-web-scraping-practical-introduction/",
    "https://www.geeksforgeeks.org/machine-learning/",
    "https://towardsdatascience.com/",
    "https://www.datacamp.com/courses/supervised-learning-with-scikit-learn",
    "https://www.udemy.com/course/machinelearning/",
    "https://www.edx.org/course/machine-learning",
    "https://www.mit.edu/research/",
    "https://www.stanford.edu/education/",
    "https://www.harvard.edu/academics/",
    "https://www.bbc.com/news/technology",
    "https://techcrunch.com/category/artificial-intelligence/",
    "https://www.theverge.com/tech",
    "https://www.wired.com/category/security/",
    "https://arstechnica.com/security/",
    "https://krebsonsecurity.com/",
    "https://www.schneier.com/",
    "https://owasp.org/www-project-top-ten/",
    "https://nvd.nist.gov/vuln/search",
    "https://cve.mitre.org/cgi-bin/cvename.cgi",
    "https://www.virustotal.com/gui/home/upload",
    "https://www.shodan.io/",
    "https://www.exploit-db.com/",
    "https://www.metasploit.com/",
    "https://nmap.org/",
    "https://www.wireshark.org/",
    "https://portswigger.net/burp",
    "https://www.kali.org/tools/",
]

PHISHING = [
    "http://paypal-secure-login.suspicious-domain.com/verify?token=abc123&user=victim",
    "http://192.168.1.1/bank/login.php?redirect=http://evil.com",
    "https://www.paypa1.com/signin/verify-account",
    "http://secure-bankofamerica.phishing.net/login",
    "http://amazon-security-alert.info/update-payment",
    "https://appleid.apple.com.phishing-site.ru/signin",
    "http://login-facebook.suspicious.xyz/checkpoint",
    "http://microsoft-support-alert.com/verify-windows?id=XXXXXXXXXX",
    "http://bit.ly/3suspicious-link-fake-bank",
    "http://www.google.com.evil-redirect.info/accounts/login",
    "http://update-your-netflix-billing.phish.com/payment",
    "https://secure.paypal.com.login.suspicious-domain.com/",
    "http://account-verify-ebay.info/signin?returnurl=original",
    "http://wellsfargo.bank-alert-update.com/login.aspx",
    "http://chase.com-secure-alert.phishing.cc/banking",
    "https://steamcommunity.com.trade-scam.xyz/tradeoffer",
    "http://instagram-login-verify.malware.info/accounts/login/",
    "http://twitter-suspended-account.phish.net/login",
    "http://linkedin-profile-update.malicious.com/verify",
    "https://dropbox.com-shared-file.phishing.info/s/fake",
    "http://icloud-account-locked.evil.com/unlock?email=victim@mail.com",
    "http://gmail-security-alert.fake.com/signin/verify",
    "http://outlook-update-required.phish.org/login?user=target",
    "http://dhl-package-tracking-notification.spam.net/track",
    "http://fedex-delivery-failed.fake-shipping.com/reschedule",
    "http://irs-tax-refund-pending.scam.com/claim?ssn=required",
    "http://covid-relief-payment.gov.phishing.com/register",
    "http://crypto-wallet-verify.scam.xyz/login?ref=bonus",
    "http://free-bitcoin-generator.evil.com/claim?wallet=address",
    "http://antivirus-alert-your-pc-infected.scam.info/download",
    "http://prize-winner-claim.phish.net/congratulations?id=12345",
    "http://survey-reward-amazon-gift-card.fake.com/complete",
    "http://www.bank0famerica.com/signin",
    "http://paypa1-verify.com/restore-access?account=target@email.com",
    "http://secure.chase-bank.phishing.cc/login",
    "http://update-billing-netflix.info/payment-method",
    "http://apple-id-suspended.malware.ru/unlock",
    "https://login.microsoftonline.com.phishingdomain.xyz/common/oauth2",
    "http://accounts.google.com.evil.net/ServiceLogin",
    "http://facebook.com.phishing.cc/login.php",
    "http://secure-login.wellsfargo.com.phish.net/auth",
    "http://verify-hsbc-account.fake.com/internet-banking",
    "http://barclays-account-locked.phishing.co.uk/login",
    "http://natwest-security-update.evil.com/verify",
    "http://payoneer-verify.scam.xyz/my-account/verify-identity",
    "http://cashapp-payment-pending.fake.net/pay",
    "http://venmo-account-verify.phish.com/identity",
    "http://zelle-bank-transfer-alert.scam.com/confirm",
    "http://coinbase-wallet-suspended.phishing.net/verify",
    "http://binance-kyc-required.fake.exchange/verify?uid=12345",
]

# Generate more variations
def make_phishing_variant(base):
    """Generate slight variations of phishing URLs"""
    variations = [
        base.replace("http://", "http://secure-").replace(".com", ".phish.com"),
        base + "&verify=1&session=" + str(random.randint(10000, 99999)),
        base.replace("login", "signin").replace("verify", "confirm"),
    ]
    return random.choice(variations)

def make_legit_variant(base):
    """Generate variations of legitimate URLs"""
    paths = ["/about", "/help", "/contact", "/search?q=test", "/blog/article-1"]
    return base.rstrip("/") + random.choice(paths)

rows = []
for url in LEGITIMATE:
    rows.append({"url": url, "label": 0})
    rows.append({"url": make_legit_variant(url), "label": 0})

for url in PHISHING:
    rows.append({"url": url, "label": 1})
    rows.append({"url": make_phishing_variant(url), "label": 1})

random.shuffle(rows)

with open("urls.csv", "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=["url", "label"])
    writer.writeheader()
    writer.writerows(rows)

print(f"Generated {len(rows)} URLs ({sum(1 for r in rows if r['label']==0)} legit, {sum(1 for r in rows if r['label']==1)} phishing)")
