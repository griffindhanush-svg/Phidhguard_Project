import re
from urllib.parse import urlparse
import tldextract

def extract_lexical_features(url):
	"""
	Extract features from URL structure
	"""
	features = {}
	# Parse URL components
	parsed = urlparse(url)
	domain_info = tldextract.extract(url)
	# Feature 1: URL Length
	features['url_length'] = len(url)
	# Feature 2: Number of dots in URL
	features['num_dots'] = url.count('.')
	# Feature 3: Presence of '@' symbol (used in phishing)
	features['has_at_symbol'] = 1 if '@' in url else 0
	# Feature 4: Presence of '//' in path (redirection)
	features['double_slash_redirect'] = 1 if url.count('//') > 1 else 0
	# Feature 5: Number of hyphens in domain
	features['num_hyphens'] = domain_info.domain.count('-')
	# Feature 6: Number of underscores
	features['num_underscores'] = url.count('_')
	# Feature 7: Number of digits in URL
	features['num_digits'] = sum(1 for c in url if c.isdigit())
	# Feature 8: Domain length
	features['domain_length'] = len(domain_info.domain)
	# Feature 9: Subdomain count
	features['num_subdomains'] = len(domain_info.subdomain.split('.')) if domain_info.subdomain else 0
	# Feature 10: Path length
	features['path_length'] = len(parsed.path)
	# Feature 11: Query parameter count
	features['num_params'] = len(parsed.query.split('&')) if parsed.query else 0
	# Feature 12: Using HTTPS
	features['is_https'] = 1 if parsed.scheme == 'https' else 0
	# Feature 13: Suspicious TLD (top-level domain)
	suspicious_tlds = ['tk', 'ml', 'ga', 'cf', 'gq']
	features['suspicious_tld'] = 1 if domain_info.suffix in suspicious_tlds else 0
	return features
