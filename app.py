from flask import Flask, render_template, request
import pickle
import numpy as np
import re
import string
from scipy.sparse import hstack

app = Flask(__name__)

# ---------------- LOAD MODEL ----------------
print("✅ Loading model...")
model = pickle.load(open("model.pkl", "rb"))
vectorizer = pickle.load(open("vectorizer.pkl", "rb"))
print("✅ Model loaded successfully!")

# ---------------- CLEAN FUNCTION ----------------
def clean_text(text):
    text = str(text).lower()
    text = text.replace("0","o").replace("1","i").replace("3","e")
    text = text.replace("@","a").replace("$","s")
    text = re.sub(r"http\S+", " url ", text)
    text = re.sub(r"\d+", " ", text)
    text = text.translate(str.maketrans('', '', string.punctuation))
    return text

# ---------------- EXTRA FEATURES ----------------
def extra_features(text):
    text = str(text).lower()
    return np.array([[
        int("http" in text),
        int(any(x in text for x in [".xyz",".ru",".click",".top",".gq",".tk",".site",".info"])),
        int("urgent" in text),
        int("verify" in text),
        int("click" in text),
        int("login" in text),
        int("reward" in text or "lottery" in text or "winner" in text),
        int("bank" in text or "account" in text),
        len(text)
    ]])

# ---------------- SAFE CHECK ----------------
def is_safe_message(text):
    safe_patterns = [
        "otp", "transaction successful", "payment successful",
        "order delivered", "meeting", "invoice attached",
        "your order", "shipment", "cab has arrived",
        "ride started", "payment received"
    ]
    return any(p in text.lower() for p in safe_patterns)

# ---------------- ADVANCED URL DETECTION ----------------
def advanced_url_check(text):
    urls = re.findall(r'(https?://\S+)', text.lower())

    score = 0
    reasons = []

    suspicious_tlds = [".xyz", ".ru", ".click", ".top", ".gq", ".tk", ".site", ".info", ".me", ".net", ".xyz", ".top", ".bid",".ml", ".ga", ".cf", ".gq", ".info", ".biz", ".site", ".online", ".live", ".icu", ".zip", ".mov", ".click", ".win", ".date", ".work"]
    suspicious_keywords = ["verify", "update", "secure", "reward", "refund", "otp", "kyc", "login", "bonus" , "lottery" , "cash prize" ]
    brand_keywords = ["bank", "paytm", "amazon", "upi", "card"]

    for url in urls:

        # 🔴 Shortened URLs
        if "bit.ly" in url or "tinyurl" in url:
            score += 4
            reasons.append("Shortened URL (high risk)")

        # 🔴 Suspicious TLD
        if any(tld in url for tld in suspicious_tlds):
            score += 3
            reasons.append("Suspicious domain extension")

        # 🔴 Keyword presence
        if any(word in url for word in suspicious_keywords):
            score += 2
            reasons.append("Phishing keywords in URL")

        # 🔴 Brand impersonation
        if any(brand in url for brand in brand_keywords):
            score += 2
            reasons.append("Brand impersonation attempt")

        # 🔴 Long URL
        if len(url) > 50:
            score += 1
            reasons.append("Long suspicious URL")

        # 🔴 Too many hyphens
        if url.count("-") >= 3:
            score += 1
            reasons.append("Too many hyphens")

        # 🔴 Fake brand patterns
        if re.search(r'(amaz0n|g00gle|paytm-secure|faceb00k)', url):
            score += 4
            reasons.append("Fake brand detected")

    return score, list(set(reasons))

# ---------------- ADVANCED MESSAGE DETECTION ----------------
def advanced_message_check(text):
    text = text.lower()

    score = 0
    reasons = []

    if any(w in text for w in ["bank", "customer", "account", "card", "kyc"]):
        score += 2
        reasons.append("Financial authority impersonation")

    if any(w in text for w in ["urgent", "immediately", "within 24 hours", "expires", "now"]):
        score += 3
        reasons.append("Urgency / deadline pressure")

    if any(w in text for w in ["blocked", "suspended", "restricted", "deactivated"]):
        score += 3
        reasons.append("Threat language")

    if any(w in text for w in ["verify", "login", "update", "upload", "enter"]):
        score += 3
        reasons.append("Sensitive data request")

    if any(w in text for w in ["refund", "reward", "points", "prize", "cashback"]):
        score += 2
        reasons.append("Financial lure")

    if "http" in text or "bit.ly" in text:
        score += 3
        reasons.append("External link present")

    if "call" in text and "fraud" in text:
        score += 2
        reasons.append("Phone scam pattern")

    return score, list(set(reasons))

# ---------------- ROUTE ----------------
@app.route("/", methods=["GET", "POST"])
def home():
    result = ""
    confidence = ""
    risk = ""
    keywords = []

    if request.method == "POST":
        text = request.form.get("message", "")

        if not text.strip():
            result = "⚠️ Please enter a message"

        else:
            try:
                cleaned = clean_text(text)

                vec_text = vectorizer.transform([cleaned])
                vec_extra = extra_features(text)
                vector = hstack([vec_text, vec_extra])

                prob = model.predict_proba(vector)[0][1]

                url_score, url_reasons = advanced_url_check(text)
                msg_score, msg_reasons = advanced_message_check(text)

                # ---------------- FINAL DECISION ----------------

                if is_safe_message(text):
                    result = "✅ SAFE"
                    risk = "LOW"

                elif url_score >= 5:
                    result = "⚠️ FRAUD DETECTED (PHISHING URL)"
                    risk = "HIGH"

                elif msg_score >= 6:
                    result = "⚠️ FRAUD DETECTED (SOCIAL ENGINEERING)"
                    risk = "HIGH"

                elif prob > 0.90:
                    result = "⚠️ FRAUD DETECTED"
                    risk = "HIGH"

                elif prob > 0.70:
                    result = "⚠️ SUSPICIOUS"
                    risk = "MEDIUM"

                else:
                    result = "✅ SAFE"
                    risk = "LOW"

                confidence = round(max(prob*100, url_score*15, msg_score*12), 2)

                keywords = list(set(url_reasons + msg_reasons))

            except Exception as e:
                print("🔥 ERROR:", e)
                result = "❌ Internal error occurred"

    return render_template(
        "index.html",
        result=result,
        confidence=confidence,
        risk=risk,
        keywords=keywords
    )

# ---------------- RUN ----------------
if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    app.run(host="0.0.0.0", port=port)
