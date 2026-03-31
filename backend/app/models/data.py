"""
Data Module - Blacklist and Brand Lists
"""

import json
from pathlib import Path
from typing import Set, Dict, List

from ..core.logging import setup_logging

logger = setup_logging("data")


def load_blacklist() -> Set[str]:
    """Load phishing domain blacklist"""
    default_blacklist = {
        "fake-login-google.com",
        "paypa1-secure.com",
        "amaz0n-verify.com",
        "netfllx-login.com",
        "faceb00k-help.com",
        "apple-id-verify.net",
        "microsoft-security.org",
        "bankofamerica-login.com",
        "wellsfargo-secure.net",
        "chase-online-verify.com",
        "ebay-authenticate.com",
        "spotify-verify.com",
        "g00gle-docs.com",
        "yahoo-verify.com",
        "linkedin-secure.net",
        "twitter-auth.com",
        "instagram-verify.net",
        "dropbox-login.com",
        "adobe-verify.net",
        "salesforce-login.com",
    }

    blacklist_path = Path("backend/app/data/blacklist.json")

    if blacklist_path.exists():
        try:
            with open(blacklist_path, "r") as f:
                data = json.load(f)
                if isinstance(data, dict) and "domains" in data:
                    return set(data["domains"])
                elif isinstance(data, list):
                    return set(data)
        except Exception as e:
            logger.warning(f"Failed to load blacklist: {e}")

    return default_blacklist


def load_brand_list() -> List[Dict[str, str]]:
    """Load list of legitimate brands for typosquatting detection"""
    default_brands = [
        {
            "name": "google",
            "aliases": ["g00gle", "googel", "gogle", "googl3", "goolge", "gooogle"],
        },
        {
            "name": "facebook",
            "aliases": ["faceb00k", "fac3book", "facebok", "face-book", "facebook-"],
        },
        {
            "name": "amazon",
            "aliases": ["amaz0n", "amazn", "amazn-", "amaz0n-", "aamazon"],
        },
        {"name": "apple", "aliases": ["app1e", "aple", "apple-", "appie"]},
        {
            "name": "microsoft",
            "aliases": ["micros0ft", "microsft", "mircosoft", "microsoft-"],
        },
        {"name": "paypal", "aliases": ["paypa1", "paypall", "paypal-", "paypaI"]},
        {"name": "netflix", "aliases": ["netfllx", "netflix-", "netflx", "n3tflix"]},
        {
            "name": "bankofamerica",
            "aliases": ["bankofamer1ca", "bankofamerca", "bankofamerica-"],
        },
        {"name": "chase", "aliases": ["chase-", "chas3", "chasse"]},
        {"name": "wellsfargo", "aliases": ["wellsfarg0", "wellsfargo-", "wellsfarg0"]},
        {"name": "linkedin", "aliases": ["linkedln", "l1nkedin", "linkedin-"]},
        {"name": "twitter", "aliases": ["tw1tter", "twtter", "twitter-"]},
        {"name": "instagram", "aliases": ["1nstagram", "instagran", "instagram-"]},
        {"name": "dropbox", "aliases": ["dr0pbox", "dropb0x", "dropbox-"]},
        {"name": "adobe", "aliases": ["ad0be", "adob3", "adobe-"]},
        {"name": "ebay", "aliases": ["eb4y", "e-bay", "ebay-"]},
    ]

    brand_path = Path("backend/app/data/brand_list.json")

    if brand_path.exists():
        try:
            with open(brand_path, "r") as f:
                data = json.load(f)
                if isinstance(data, list) and len(data) > 0:
                    if isinstance(data[0], str):
                        return [{"name": b, "aliases": []} for b in data]
                    return data
        except Exception as e:
            logger.warning(f"Failed to load brand list: {e}")

    return default_brands


BLACKLIST = load_blacklist()
BRAND_LIST = load_brand_list()
