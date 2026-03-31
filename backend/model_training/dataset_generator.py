import random
import csv
import os
from typing import List, Tuple

LEGITIMATE_DOMAINS = [
    "google.com",
    "facebook.com",
    "amazon.com",
    "microsoft.com",
    "apple.com",
    "twitter.com",
    "instagram.com",
    "linkedin.com",
    "github.com",
    "stackoverflow.com",
    "netflix.com",
    "youtube.com",
    "reddit.com",
    "wikipedia.org",
    "dropbox.com",
    "slack.com",
    "zoom.us",
    "shopify.com",
    "stripe.com",
    "cloudflare.com",
    "adobe.com",
    "salesforce.com",
    "oracle.com",
    "ibm.com",
    "intel.com",
    "nvidia.com",
    "amd.com",
    "dell.com",
    "hp.com",
    "lenovo.com",
    "cnn.com",
    "bbc.com",
    "nytimes.com",
    "theguardian.com",
    "reuters.com",
    "bloomberg.com",
    "forbes.com",
    "techcrunch.com",
    "wired.com",
    "ars Technica",
    "ebay.com",
    "alibaba.com",
    "walmart.com",
    "target.com",
    "bestbuy.com",
    "paypal.com",
    "bankofamerica.com",
    "chase.com",
    "wellsfargo.com",
    "citi.com",
    "Capital One.com",
    "americanexpress.com",
    "discover.com",
    "usbank.com",
    "tdbank.com",
]

LEGITIMATE_PATHS = [
    "",
    "/search",
    "/profile",
    "/settings",
    "/about",
    "/help",
    "/contact",
    "/products",
    "/services",
    "/blog",
    "/news",
    "/careers",
    "/press",
    "/support",
    "/faq",
    "/terms",
    "/privacy",
    "/legal",
    "/sitemap",
    "/images",
    "/videos",
    "/downloads",
    "/docs",
    "/api",
    "/static",
    "/assets",
    "/css",
    "/js",
    "/img",
    "/media",
    "/content",
    "/user",
]

PHISHING_KEYWORDS = [
    "login",
    "verify",
    "bank",
    "secure",
    "update",
    "account",
    "password",
    "signin",
    "confirm",
    "alert",
    "urgent",
    "suspend",
    "validate",
    "unlock",
    "security",
    "paypal",
    "amazon",
    "apple",
    "microsoft",
    "google",
    "netflix",
    "facebook",
    "instagram",
    "ebay",
    "pay",
    "billing",
    "support",
    "help",
    "customer",
    "service",
    "recovery",
    "reset",
    "access",
    "reward",
    "winner",
    "prize",
    "claim",
    "limited",
    "action",
    "required",
    "immediate",
    "suspended",
    "locked",
    "verifyid",
    "secureserver",
    "trustedsite",
    "authentic",
    "official",
    "info",
]

PHISHING_PATTERNS = [
    "login",
    "verify",
    "secure",
    "update",
    "account",
    "signin",
    "confirm",
    "validate",
    "unlock",
    "recover",
    "reset",
    "authenticate",
    "banking",
    "payment",
    "billing",
    "wallet",
    "crypto",
    "bitcoin",
    "prize",
]


def generate_legitimate_url() -> str:
    domain = random.choice(LEGITIMATE_DOMAINS)
    subdomain_count = random.choices([0, 1, 2], weights=[70, 25, 5])[0]

    if subdomain_count > 0 and random.random() > 0.3:
        subdomains = [
            random.choice(
                ["www", "mail", "ftp", "api", "blog", "shop", "cdn", "static"]
            )
            for _ in range(subdomain_count)
        ]
        domain = ".".join(subdomains) + "." + domain

    scheme = random.choice(["https", "https", "https", "http"])
    path = random.choice(LEGITIMATE_PATHS)

    if random.random() > 0.7 and path:
        path = (
            path
            + "/"
            + random.choice(
                ["index.html", "page", "id", "user", "item", "post", "article"]
            )
        )

    query = ""
    if random.random() > 0.8:
        params = random.choice(
            ["q", "search", "id", "page", "ref", "src", "utm_source"]
        )
        values = random.choice(["test", "home", "profile", "123", "abc", "xyz"])
        query = f"?{params}={values}"

    url = f"{scheme}://{domain}{path}{query}"
    return url


def generate_phishing_url() -> str:
    patterns = random.choice(
        [
            "keyword_subdomain",
            "keyword_path",
            "ip_address",
            "homograph",
            "typosquat",
            "multiple_subdomains",
            "random_path",
        ]
    )

    keyword = random.choice(PHISHING_KEYWORDS)
    legitimate_domain = random.choice(LEGITIMATE_DOMAINS)

    if patterns == "keyword_subdomain":
        brand = random.choice(
            [
                "paypal",
                "apple",
                "microsoft",
                "google",
                "amazon",
                "facebook",
                "netflix",
                "ebay",
            ]
        )
        fake_tld = random.choice(
            ["com", "net", "org", "info", "biz", "co", "us", "ru", "cn"]
        )
        subdomains = random.randint(2, 4)
        subdomain_parts = [
            keyword,
            random.choice(["secure", "login", "verify", "auth", "account"]),
            str(random.randint(1, 99)),
        ]
        domain = ".".join(subdomain_parts) + "." + brand + "." + fake_tld
        scheme = "https"

    elif patterns == "keyword_path":
        brand = random.choice(
            ["paypal", "apple", "microsoft", "google", "amazon", "facebook"]
        )
        base_domain = brand + "." + random.choice(["com", "net", "org", "co"])
        subdomain = random.choice(["www", "secure", "login", ""])
        if subdomain:
            domain = subdomain + "." + base_domain
        else:
            domain = base_domain
        scheme = random.choice(["http", "https"])
        path = "/" + keyword

    elif patterns == "ip_address":
        ip = f"{random.randint(1, 255)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 255)}"
        domain = ip
        scheme = "http"
        path = "/" + random.choice(PHISHING_PATTERNS)

    elif patterns == "homograph":
        a_chars = "а"  # Cyrillic а instead of Latin a
        brand = random.choice(
            ["pаypal", "g00gle", "аpple", "аmazon", "fаcebook", "nеtflix"]
        )
        brand = brand.replace("а", a_chars).replace("е", "е")
        domain = brand + "." + random.choice(["com", "net", "org", "info"])
        scheme = "https"

    elif patterns == "typosquat":
        typo_variants = {
            "google": ["g00gle", "googel", "gooogle", "gogle", "goolge"],
            "facebook": ["facebok", "facbook", "facebook", "faccebook"],
            "amazon": ["amazn", "amazom", "amazom", "amazn"],
            "paypal": ["paypa", "paypall", "paypa1", "p4ypal"],
            "apple": ["aplle", "aple", "appple", "appl3"],
        }
        brand = random.choice(list(typo_variants.keys()))
        typo = random.choice(typo_variants[brand])
        domain = typo + "." + random.choice(["com", "net", "org", "co", "info"])
        scheme = random.choice(["http", "https"])

    elif patterns == "multiple_subdomains":
        subs = [
            keyword,
            "secure",
            "login",
            random.choice(["verify", "auth", "account"]),
        ]
        domain = ".".join(subs) + "." + legitimate_domain
        scheme = "https"

    else:  # random_path
        domain = random.choice(
            [
                legitimate_domain,
                keyword + "-" + legitimate_domain,
                legitimate_domain.replace(".com", "-" + keyword + ".com"),
            ]
        )
        scheme = random.choice(["http", "https"])
        path = (
            "/"
            + random.choice(PHISHING_PATTERNS)
            + "/"
            + random.choice(["index", "login", "secure"])
        )

    has_at_symbol = random.random() > 0.85
    has_double_slash = random.random() > 0.8

    query = ""
    if random.random() > 0.6:
        params = random.choice(
            ["cmd", "id", "token", "session", "auth", "verify", "confirm"]
        )
        values = random.choice(
            ["login", "verify", "secure", "account", random.randint(1000, 9999)]
        )
        query = f"?{params}={values}"

    url = f"{scheme}://{domain}{path if 'path' in dir() else '/' + keyword}{query}"

    if has_at_symbol:
        at_pos = random.randint(7, len(url) - 10)
        url = url[:at_pos] + "@" + url[at_pos:]

    if has_double_slash:
        url = url.replace("://", ":////")

    return url


def generate_dataset(
    num_samples: int = 10000, output_path: str = None
) -> List[Tuple[str, int]]:
    dataset = []

    phishing_count = num_samples // 2
    legitimate_count = num_samples - phishing_count

    print(f"Generating {phishing_count} phishing URLs...")
    for _ in range(phishing_count):
        url = generate_phishing_url()
        dataset.append((url, 1))

    print(f"Generating {legitimate_count} legitimate URLs...")
    for _ in range(legitimate_count):
        url = generate_legitimate_url()
        dataset.append((url, 0))

    random.shuffle(dataset)

    if output_path:
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        with open(output_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["url", "label"])
            writer.writerows(dataset)
        print(f"Dataset saved to {output_path}")

    return dataset


def load_dataset(path: str) -> List[Tuple[str, int]]:
    dataset = []
    with open(path, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        next(reader)
        for row in reader:
            if len(row) >= 2:
                dataset.append((row[0], int(row[1])))
    return dataset


if __name__ == "__main__":
    output_dir = os.path.join(os.path.dirname(__file__), "dataset")
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, "phishing_dataset.csv")

    dataset = generate_dataset(num_samples=15000, output_path=output_path)
    print(f"Total samples: {len(dataset)}")
    print(f"Phishing: {sum(1 for _, label in dataset if label == 1)}")
    print(f"Legitimate: {sum(1 for _, label in dataset if label == 0)}")
