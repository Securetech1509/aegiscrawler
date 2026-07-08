"""
Lightweight, transparent NLP routine.

The routine is deliberately rule-based and deterministic so that its outputs are fully
auditable and reproducible from the stored dataset. It performs tokenisation,
normalisation, keyword detection, term-frequency counting, and co-occurrence analysis.
"""

import re
from collections import defaultdict, Counter


def tokenise(text):
    """Split text into lowercase word tokens, stripped of punctuation."""
    if not text:
        return []
    text = text.lower()
    tokens = re.findall(r"[a-z0-9][a-z0-9\-']+", text)
    return tokens


def detect_categories(text, keyword_categories):
    """
    Return the set of keyword categories present in the text and the specific
    matched terms, using transparent substring matching on normalised text.
    """
    normalised = " " + text.lower() + " "
    matched = {}
    for category, terms in keyword_categories.items():
        hits = [t for t in terms if t in normalised]
        if hits:
            matched[category] = hits
    return matched


def term_frequency(records, keyword_categories):
    """Count how many records match each keyword category across the corpus."""
    counts = Counter()
    for rec in records:
        for category in rec.get("categories", []):
            counts[category] += 1
    return dict(counts)


def co_occurrence(records):
    """
    Build a symmetric co-occurrence count of category pairs that appear together
    within the same record.
    """
    pair_counts = defaultdict(int)
    for rec in records:
        cats = sorted(set(rec.get("categories", [])))
        for i in range(len(cats)):
            for j in range(i + 1, len(cats)):
                pair_counts[(cats[i], cats[j])] += 1
    return dict(pair_counts)
