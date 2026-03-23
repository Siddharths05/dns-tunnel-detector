import pandas as pd
import random
import math
import string
from collections import Counter

def entropy(s):
    c = Counter(s)
    l = len(s)
    return -sum((v/l)*math.log2(v/l) for v in c.values()) if l else 0


LEGIT_SUBDOMAINS = [
    'www','mail','api','cdn','static','assets','login',
    'auth','app','docs','support','help','blog','shop'
]
LEGIT_DOMAINS = [
    'google.com','github.com','microsoft.com','amazon.com',
    'cloudflare.com','stripe.com','twilio.com','slack.com'
]

def make_legit():
    sub = random.choice(LEGIT_SUBDOMAINS)
    domain = random.choice(LEGIT_DOMAINS)
    full = f"{sub}.{domain}"
    parts = full.split('.')
    return {
        'domain':           full,
        'entropy':          round(entropy(sub), 4),
        'subdomain_length': len(sub),
        'total_length':     len(full),
        'label_count':      len(parts),
        'longest_label':    max(len(p) for p in parts),
        'query_freq':       random.randint(1, 8),
        'type_suspicious':  0,
        'label':            0,   # 0 = legitimat
    }

def make_tunnel():
    
    length = random.randint(20, 55)
    charset = string.ascii_letters + string.digits + '+-'
    sub = ''.join(random.choices(charset, k=length))
    tld = random.choice(['tunnel.net','c2.io','exfil.cc','dnstun.org'])
    full = f"{sub}.{tld}"
    parts = full.split('.')
    qtype = random.choice([0, 0, 0, 1])  
    return {
        'domain':           full,
        'entropy':          round(entropy(sub), 4),
        'subdomain_length': len(sub),
        'total_length':     len(full),
        'label_count':      len(parts),
        'longest_label':    max(len(p) for p in parts),
        'query_freq':       random.randint(15, 80),  
        'type_suspicious':  qtype,
        'label':            1,   # 1 = tunneling
    }

if __name__ == '__main__':
    rows = [make_legit() for _ in range(2000)] + \
           [make_tunnel() for _ in range(500)]
    random.shuffle(rows)
    df = pd.DataFrame(rows)
    df.to_csv('data/train_data.csv', index=False)
    print(f"[+] Generated {len(df)} samples -> data/train_data.csv")
    print(df['label'].value_counts())