import pandas as pd
from urllib.parse import urlparse
import ipaddress

# Build 11 lexical features from URL text only; no webpage content is downloaded.
def extract_url_features(url):
    # Standardise the input representation and remove surrounding whitespace.
    url = str(url).strip()

    # Handle addresses with or without a scheme, then separate the host and path.
    parsed_url = urlparse(url if "://" in url else "//" + url)
    path = parsed_url.path or ""
    hostname = parsed_url.hostname or ""
    # Estimate subdomains from dot-separated host parts; this is not public-suffix-aware.
    hostname_parts = hostname.split(".")
    subdomain_count = max(len(hostname_parts) - 2, 0)
    # Measure hostname and path lengths independently from the complete URL length.
    hostname_length = len(hostname)
    path_length = len(path)

    # Detect IPv4 or IPv6 hostnames; ordinary domain names cause ip_address to raise ValueError.
    try:
        ipaddress.ip_address(hostname)
        uses_ip_address = 1
    except ValueError:
        uses_ip_address = 0
    
    # Keep feature names and order consistent: the processing and model scripts derive their schema here.
    return {
        # Count characters and punctuation as lightweight indicators of URL structure.
        "url_length": len(url),
        "digit_count": sum(c.isdigit() for c in url),
        "dot_count": url.count('.'),
        "hyphen_count": url.count('-'),
        "special_count": sum(not c.isalnum() for c in url),
        # Represent presence checks as 0 or 1 so all feature values remain numeric.
        "uses_ip_address": uses_ip_address,
        "uses_https": int(url.lower().startswith("https://")),
        "has_question_mark": int(url.find('?') != -1),
        # Include host and path structure alongside whole-URL character counts.
        "subdomain_count": subdomain_count,
        "hostname_length": hostname_length,
        "path_length": path_length
    }


# Legacy binary export entry point; the current multiclass pipeline imports the function above.
if __name__ == "__main__":

    # Read the older cleaned file, whose numeric label uses 0 for benign and 1 for phishing.
    da_base = pd.read_csv("Data/processed/cleaned_urls.csv")

    # Create one feature row per source URL, preserving source row order.
    feature_data = pd.DataFrame(
        da_base["url"].apply(extract_url_features).tolist()
    )

    # Attach the legacy target after feature extraction so it is not treated as an input feature.
    feature_data["label"] = da_base["label"]

    # Save the older feature-only dataset used by the original binary experiments.
    feature_data.to_csv("Data/processed/url_features.csv", index=False)

    # Display the output size and sample rows for a quick manual check.
    print(feature_data.shape)
    print(feature_data.head())
