import re
from urllib.parse import urlparse

def preprocess_url(url: str) -> str:
    """Preprocess URL for feature extraction."""
    # Lowercase
    url = url.lower()
    # Remove protocols
    url = re.sub(r'^https?://', '', url)
    return url

def extract_additional_features(url: str) -> list:
    """Extract additional features beyond basic ones."""
    features = []
    
    # Entropy of URL
    entropy = calculate_entropy(url)
    features.append(entropy)
    
    # Number of subdomains
    parsed = urlparse('http://' + url)
    subdomains = parsed.netloc.split('.')
    features.append(len(subdomains) - 2 if len(subdomains) > 2 else 0)
    
    # Has IP address
    has_ip = bool(re.match(r'\d+\.\d+\.\d+\.\d+', parsed.netloc))
    features.append(1 if has_ip else 0)
    
    return features

def calculate_entropy(string: str) -> float:
    """Calculate Shannon entropy of a string."""
    from collections import Counter
    import math
    if not string:
        return 0
    entropy = 0
    length = len(string)
    for count in Counter(string).values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy
