import math
from collections import Counter, defaultdict
from datetime import datetime, timedelta

WHITELIST = {
    'google.com', 'github.com', 'youtube.com', 'microsoft.com',
    'cloudflare.com', 'amazon.com', 'netflix.com', 'reddit.com',
    'discord.com', 'spotify.com', 'twitter.com', 'linkedin.com',
    'stackoverflow.com', 'twitch.tv', 'stripe.com', 'apple.com',
    'icloud.com', 'amazonaws.com', 'akamai.net', 'fastly.net',
    'vscode-cdn.net', 'exp-tas.com', 'wg.spotify.com',
    'in-addr.arpa', 'ip6.arpa',
}

SUSPICIOUS_TYPES = {'TXT', 'NULL', 'MX', 'CNAME', 'SRV'}

def shannon_entropy(text):
    if not text:
        return 0.0
    counts = Counter(text.lower())
    length = len(text)
    return round(-sum((c/length)*math.log2(c/length) for c in counts.values()), 4)

def analyze_length(domain):
    parts = domain.split('.')
    subdomain = parts[0] if len(parts) > 2 else ''
    return {
        'total_length':     len(domain),
        'subdomain_length': len(subdomain),
        'label_count':      len(parts),
        'longest_label':    max(len(p) for p in parts) if parts else 0,
    }

class FrequencyTracker:
    def __init__(self, window_seconds=60, threshold=50):
        self.window = timedelta(seconds=window_seconds)
        self.threshold = threshold
        self._log = defaultdict(list)

    def record(self, src_ip, domain):
        key = (src_ip, domain)
        now = datetime.now()
        cutoff = now - self.window
        self._log[key] = [t for t in self._log[key] if t > cutoff]
        self._log[key].append(now)
        count = len(self._log[key])
        return {'count': count, 'flagged': count >= self.threshold}

_freq_tracker = FrequencyTracker(window_seconds=60, threshold=50)

def run_rules(packet_features):
    domain     = packet_features['domain']
    src_ip     = packet_features['src_ip']
    query_type = packet_features['type']

   
    base_domain = '.'.join(domain.split('.')[-2:])
    if base_domain in WHITELIST or any(domain.endswith(w) for w in WHITELIST):
        return {
            'entropy': 0.0, 'subdomain_length': 0,
            'total_length': len(domain),
            'label_count': len(domain.split('.')),
            'longest_label': 0, 'query_freq': 0,
            'type_suspicious': 0,
            'flags': [], 'rule_flagged': False,
        }

    parts     = domain.split('.')
    subdomain = parts[0] if len(parts) > 2 else domain
    entropy   = shannon_entropy(subdomain)
    length    = analyze_length(domain)
    freq      = _freq_tracker.record(src_ip, domain)

    flags = []
    if entropy > 3.5:
        flags.append(f'High entropy ({entropy})')
    if length['subdomain_length'] > 30:
        flags.append(f'Long subdomain ({length["subdomain_length"]} chars)')
    if freq['flagged']:
        flags.append(f'High frequency ({freq["count"]}/min)')
    if query_type in SUSPICIOUS_TYPES:
        flags.append(f'Suspicious type ({query_type})')

    return {
        'entropy':          entropy,
        'subdomain_length': length['subdomain_length'],
        'total_length':     length['total_length'],
        'label_count':      length['label_count'],
        'longest_label':    length['longest_label'],
        'query_freq':       freq['count'],
        'type_suspicious':  1 if query_type in SUSPICIOUS_TYPES else 0,
        'flags':            flags,
        'rule_flagged':     len(flags) > 0,
    }