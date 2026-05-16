import re

class EmailRiskAnalyzer:
    def __init__(self):
        self.urgent_keywords = [
            "urgent", "immediately", "act now",
            "verify now", "account suspended"
        ]

        self.sensitive_keywords = [
            "password", "otp", "bank account",
            "credit card", "pin"
        ]

        self.trusted_domains = [
            "google.com",
            "microsoft.com",
            "amazon.com",
            "paypal.com"
        ]

    def extract_links(self, text):
        pattern = r'https?://[^\s]+'
        return re.findall(pattern, text)

    def check_links(self, links):
        suspicious = []

        for link in links:
            match = re.search(
                r'https?://(?:www\.)?([^/]+)',
                link
            )

            if match:
                domain = match.group(1)

                if domain not in self.trusted_domains:
                    suspicious.append(domain)

        return suspicious

    def analyze(self, text):
        score = 0
        flags = []

        text = text.lower()

        # Urgency check
        for word in self.urgent_keywords:
            if word in text:
                flags.append(
                    f"Urgency detected: {word}"
                )
                score += 2

        # Sensitive data check
        for word in self.sensitive_keywords:
            if word in text:
                flags.append(
                    f"Sensitive request: {word}"
                )
                score += 3

        # Link check
        links = self.extract_links(text)
        suspicious = self.check_links(links)

        for domain in suspicious:
            flags.append(
                f"Suspicious link: {domain}"
            )
            score += 4

        # Risk level
        if score >= 8:
            level = "HIGH RISK"
        elif score >= 4:
            level = "MEDIUM RISK"
        else:
            level = "LOW RISK"

        return score, level, flags


# Create object
analyzer = EmailRiskAnalyzer()

# User input
email = input("Enter email content:\n")

score, level, flags = analyzer.analyze(email)

print("\n--- Analysis Result ---")
print("Risk Score:", score)
print("Risk Level:", level)

if flags:
    print("\nDetected Issues:")
    for i in flags:
        print("-", i)
else:
    print("No suspicious patterns found.")