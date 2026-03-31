"""
Dataset Generator - Create synthetic phishing/legitimate URL dataset
"""

import random
import csv
from pathlib import Path
from typing import List, Tuple
import sys

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from app.utils.feature_extractor import FEATURE_NAMES


class URLDatasetGenerator:
    """Generate synthetic dataset of phishing and legitimate URLs"""

    def __init__(self):
        self.legitimate_patterns = [
            "https://www.google.com/search?q={}",
            "https://github.com/{}/repo",
            "https://stackoverflow.com/questions/{}",
            "https://www.wikipedia.org/wiki/{}",
            "https://api.github.com/users/{}/repos",
            "https://www.youtube.com/watch?v={}",
            "https://en.wikipedia.org/wiki/{}",
            "https://www.amazon.com/s?k={}",
            "https://www.linkedin.com/in/{}",
            "https://twitter.com/{}",
            "https://www.reddit.com/r/{}/",
            "https://www.medium.com/@{}/",
            "https://www.microsoft.com/{}/",
            "https://www.apple.com/{}/",
            "https://www.netflix.com/browse/{}",
            "https://www.facebook.com/{}/",
            "https://www.instagram.com/{}/",
            "https://www.tiktok.com/@{}/",
            "https://www.spotify.com/{}/",
            "https://www.pinterest.com/{}/",
            "https://www.dropbox.com/{}/",
            "https://www.slack.com/{}/",
            "https://www.zoom.us/{}/",
            "https://www.salesforce.com/{}/",
            "https://www.cisco.com/{}/",
            "https://www.ibm.com/{}/",
            "https://www.oracle.com/{}/",
            "https://www.sap.com/{}/",
            "https://www.adobe.com/{}/",
            "https://www.autodesk.com/{}/",
            "https://www.intel.com/{}/",
            "https://www.nvidia.com/{}/",
            "https://www.amd.com/{}/",
            "https://www.dell.com/{}/",
            "https://www.hp.com/{}/",
            "https://www.lenovo.com/{}/",
            "https://www.asus.com/{}/",
            "https://www.samsung.com/{}/",
            "https://www.lg.com/{}/",
            "https://www.sony.com/{}/",
            "https://www.nike.com/{}/",
            "https://www.adidas.com/{}/",
            "https://www.uber.com/{}/",
            "https://www.lyft.com/{}/",
            "https://www.airbnb.com/{}/",
            "https://www.booking.com/{}/",
            "https://www.cnn.com/{}/",
            "https://www.bbc.com/{}/",
            "https://www.nytimes.com/{}/",
            "https://www.washingtonpost.com/{}/",
            "https://www.theguardian.com/{}/",
            "https://www.forbes.com/{}/",
            "https://www.bloomberg.com/{}/",
            "https://www.cnbc.com/{}/",
            "https://www.reuters.com/{}/",
            "https://www.apnews.com/{}/",
        ]

        self.phishing_patterns = [
            "http://{}.tk/fake-login/",
            "http://{}.xyz/secure/signin?redirect=bank",
            "http://{}.top/verify-account/",
            "http://{}.work/login.php",
            "http://{}.click/paypal-secure",
            "http://{}.link/amazon-verify",
            "http://{}.online/apple-id-reset",
            "http://login-{}.com/secure",
            "http://{}-verify.net/account",
            "http://www.{}-security.org",
            "http://{}.ga/suspicious-login",
            "http://{}.cf/phishing-page",
            "http://{}.ml/fake-bank",
            "http://{}.gq/scam-website",
            "http://paypal-{}.xyz/verify",
            "http://amazon-{}.com/update",
            "http://google-{}.net/docs",
            "http://apple-{}.org/icloud",
            "http://netflix-{}.info/account",
            "http://facebook-{}.com/help",
            "http://{}-support.com/ticket",
            "http://secure-{}-verify.com",
            "http://{}-account-limited.com",
            "http://bank-{}-alert.xyz/",
            "http://{}-suspended.com/unlock",
            "http://{}-security-alert.net",
            "http://www.{}-protect.com",
            "http://{}-recovery.info/",
            "http://{}-authentication.org",
            "http://{}-password-reset.com",
        ]

        self.random_words = [
            "password",
            "reset",
            "update",
            "secure",
            "verify",
            "account",
            "login",
            "signin",
            "authenticate",
            "confirm",
            "validate",
            "suspend",
            "restrict",
            "limited",
            "alert",
            "warning",
            "urgent",
            "action",
            "required",
            "immediate",
            "important",
            "security",
            "banking",
            "payment",
            "credit",
            "debit",
            "social",
            "media",
            "email",
            "mail",
            "inbox",
        ]

        self.brand_names = [
            "google",
            "facebook",
            "amazon",
            "apple",
            "microsoft",
            "paypal",
            "netflix",
            "bankofamerica",
            "chase",
            "wellsfargo",
            "linkedin",
            "twitter",
            "instagram",
            "dropbox",
            "adobe",
            "ebay",
            "spotify",
            "reddit",
            "youtube",
            "whatsapp",
            "uber",
            "airbnb",
            "booking",
            "cnn",
            "bbc",
        ]

    def generate_legitimate_url(self) -> str:
        """Generate a legitimate URL"""
        pattern = random.choice(self.legitimate_patterns)
        word = random.choice(self.random_words)
        brand = random.choice(self.brand_names)
        word_choice = random.choice([word, brand])

        url = pattern.format(word_choice)

        if random.random() > 0.5:
            params = ["page", "limit", "offset", "sort", "filter"]
            param = random.choice(params)
            value = random.randint(1, 100)
            url += f"?{param}={value}"

        return url

    def generate_phishing_url(self) -> str:
        """Generate a phishing URL"""
        pattern = random.choice(self.phishing_patterns)

        if "{}" in pattern:
            brand = random.choice(self.brand_names)
            variations = [
                brand,
                brand + str(random.randint(0, 9)),
                brand.replace("o", "0").replace("i", "1"),
                brand[:3] + str(random.randint(100, 999)),
                brand + "-login",
            ]
            phishing_brand = random.choice(variations)
            url = pattern.format(phishing_brand)
        else:
            url = pattern.format("").format("")

        if random.random() > 0.3:
            paths = ["login", "secure", "verify", "account", "update", "confirm"]
            path = random.choice(paths)
            if "?" in url:
                url += f"&path={path}"
            else:
                url += f"?path={path}"

        return url

    def generate_urls(
        self, n_legitimate: int = 10000, n_phishing: int = 10000
    ) -> List[Tuple[str, int]]:
        """Generate mixed dataset"""
        urls = []

        for _ in range(n_legitimate):
            urls.append((self.generate_legitimate_url(), 0))

        for _ in range(n_phishing):
            urls.append((self.generate_phishing_url(), 1))

        random.shuffle(urls)
        return urls

    def save_dataset(
        self, output_path: str, n_legitimate: int = 10000, n_phishing: int = 10000
    ):
        """Save dataset to CSV"""
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)

        urls = self.generate_urls(n_legitimate, n_phishing)

        with open(output_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["url", "label"])
            for url, label in urls:
                writer.writerow([url, label])

        print(f"Dataset saved to {output_path}")
        print(f"Total samples: {len(urls)}")
        print(f"Legitimate: {n_legitimate}, Phishing: {n_phishing}")


def generate_dataset(output_path: str = "backend/training/dataset.csv"):
    """Generate the full dataset"""
    generator = URLDatasetGenerator()
    generator.save_dataset(output_path, n_legitimate=15000, n_phishing=15000)


if __name__ == "__main__":
    generate_dataset()
