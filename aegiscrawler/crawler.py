"""
Tor-routed crawler.

Fetches publicly viewable pages through the Tor SOCKS5 proxy, follows links within an
approved scope up to a configurable depth, extracts readable text, runs keyword
detection, applies forensic hashing/timestamping, and writes structured records to
storage.

The crawler is strictly passive: it only reads publicly visible content and never
authenticates, interacts, or transacts. It respects a visited-URL set (to avoid loops
and duplicate fetches), a crawl-depth limit, a maximum page count, a per-request delay,
and a domain/onion scope restriction so it never wanders outside the approved targets.

The HTTP and link-discovery approach follows the open-source TorBot project
(https://github.com/DedSecInside/torbot), adapted here for keyword-driven forensic
collection.
"""

import time
import itertools
from collections import deque
from urllib.parse import urljoin, urldefrag, urlparse

import requests
from bs4 import BeautifulSoup


# ---------------------------------------------------------------------------
# Tor session
# ---------------------------------------------------------------------------
class TorSession:
    """A requests session routed through the Tor SOCKS5 proxy, with simple retries."""

    def __init__(self, proxy, user_agent, timeout, max_retries=2):
        self.timeout = timeout
        self.max_retries = max_retries
        self.session = requests.Session()
        self.session.proxies = {"http": proxy, "https": proxy}
        self.session.headers.update({"User-Agent": user_agent})

    def check_tor(self):
        """Confirm traffic is routed through Tor by querying the Tor Project check API."""
        try:
            r = self.session.get(
                "https://check.torproject.org/api/ip", timeout=self.timeout
            )
            data = r.json()
            return bool(data.get("IsTor", False)), data.get("IP", "unknown")
        except Exception as exc:  # noqa: BLE001
            return False, f"check failed: {exc}"

    def fetch(self, url):
        """
        Fetch a URL with retry on transient failure (common over Tor).
        Returns (status_code, html) on success, or (None, error_message) on failure.
        """
        last_error = "unknown error"
        for attempt in range(self.max_retries + 1):
            try:
                r = self.session.get(url, timeout=self.timeout)
                return r.status_code, r.text
            except Exception as exc:  # noqa: BLE001
                last_error = str(exc)
                if attempt < self.max_retries:
                    time.sleep(1.5 * (attempt + 1))  # simple backoff
        return None, last_error


# ---------------------------------------------------------------------------
# HTML parsing helpers
# ---------------------------------------------------------------------------
def parse_html(html):
    """Return a BeautifulSoup object using Python's built-in parser (no lxml needed)."""
    return BeautifulSoup(html, "html.parser")


def extract_text_and_title(soup):
    """Extract a page title and readable text from a parsed page."""
    title = soup.title.string.strip() if soup.title and soup.title.string else ""
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    text = " ".join(soup.get_text(separator=" ").split())
    return title, text


def extract_links(soup, base_url):
    """
    Return the set of absolute, fragment-stripped http(s) links found on a page.
    Relative links are resolved against base_url.
    """
    links = set()
    for anchor in soup.find_all("a", href=True):
        href = anchor["href"].strip()
        if not href or href.startswith(("mailto:", "javascript:", "tel:", "#")):
            continue
        absolute = urljoin(base_url, href)
        absolute, _ = urldefrag(absolute)  # drop #fragments
        if absolute.startswith(("http://", "https://")):
            links.add(absolute)
    return links


def same_scope(url, allowed_domains):
    """
    Return True if the URL's domain is within the approved scope.
    If allowed_domains is empty, every domain is out of scope (safe default:
    the crawler will only fetch the explicitly seeded URLs).
    """
    if not allowed_domains:
        return False
    domain = urlparse(url).netloc.lower()
    return any(domain == d.lower() or domain.endswith("." + d.lower())
               for d in allowed_domains)


# ---------------------------------------------------------------------------
# Crawler
# ---------------------------------------------------------------------------
class Crawler:
    """
    A breadth-first, scope-limited, Tor-routed crawler.

    For each page it: fetches (with retries), records forensic metadata, runs keyword
    detection, stores any threat-relevant record, then enqueues in-scope links for
    further crawling until the depth limit or maximum page count is reached.
    """

    def __init__(self, settings, forensics, storage, nlp):
        self.settings = settings
        self.forensics = forensics
        self.storage = storage
        self.nlp = nlp
        self.session = TorSession(
            settings.TOR_SOCKS_PROXY,
            settings.USER_AGENT,
            settings.REQUEST_TIMEOUT,
            getattr(settings, "MAX_RETRIES", 2),
        )
        self._id_counter = itertools.count(1)
        self.custody = forensics.ChainOfCustody(settings.CUSTODY_LOG)
        self.visited = set()
        self.stats = {"collected": 0, "errors": 0, "pages_visited": 0, "sources": set()}

    # -- per-page processing -------------------------------------------------
    def process_page(self, url, html):
        """Parse a fetched page, store a record if relevant, and return discovered links."""
        soup = parse_html(html)
        title, text = extract_text_and_title(soup)

        matched = self.nlp.detect_categories(text, self.settings.KEYWORD_CATEGORIES)
        if matched:
            fp = self.forensics.fingerprint(text)
            record = {
                "log_id": next(self._id_counter),
                "source": url,
                "title": title[:200],
                "categories": list(matched.keys()),
                "keyword_hits": sorted({h for hits in matched.values() for h in hits}),
                "timestamp": fp["timestamp"],
                "md5": fp["md5"],
                "sha256": fp["sha256"],
                "storage": "onion-storage/dark_web_dataset",
            }
            self.storage.append_jsonl(self.settings.JSONL_FILE, record)
            self.storage.append_csv(self.settings.CSV_FILE, record)
            self.custody.record(
                "record_written",
                f"log #{record['log_id']} from {url} sha256={fp['sha256'][:12]}...",
            )
            self.stats["collected"] += 1
            self.stats["sources"].add(url)

        return extract_links(soup, url)

    # -- main crawl loop -----------------------------------------------------
    def run(self, seeds=None):
        """
        Breadth-first crawl starting from the seed URLs.

        Honours settings.CRAWL_DEPTH (how many link-hops to follow),
        settings.MAX_PAGES (hard cap on pages fetched), settings.ALLOWED_DOMAINS
        (scope), and settings.REQUEST_DELAY (politeness delay between requests).
        """
        seeds = seeds if seeds is not None else self.settings.TARGET_URLS
        depth_limit = getattr(self.settings, "CRAWL_DEPTH", 1)
        max_pages = getattr(self.settings, "MAX_PAGES", 500)
        allowed = getattr(self.settings, "ALLOWED_DOMAINS", [])

        is_tor, ip = self.session.check_tor()
        self.custody.record("tor_check", f"IsTor={is_tor} exit={ip}")
        if not is_tor:
            print(f"[!] Warning: traffic is not confirmed through Tor (exit={ip}).")

        # queue holds (url, depth)
        queue = deque((seed, 0) for seed in seeds)
        results = []

        while queue and self.stats["pages_visited"] < max_pages:
            url, depth = queue.popleft()
            if url in self.visited:
                continue
            self.visited.add(url)

            status, payload = self.session.fetch(url)
            self.stats["pages_visited"] += 1

            if status is None or status >= 400:
                self.stats["errors"] += 1
                self.custody.record("fetch_error", f"{url} :: {payload}")
                time.sleep(self.settings.REQUEST_DELAY)
                continue

            try:
                links = self.process_page(url, payload)
            except Exception as exc:  # noqa: BLE001
                self.stats["errors"] += 1
                self.custody.record("parse_error", f"{url} :: {exc}")
                time.sleep(self.settings.REQUEST_DELAY)
                continue

            # enqueue in-scope, unseen links for the next depth level
            if depth < depth_limit:
                for link in links:
                    if link not in self.visited and same_scope(link, allowed):
                        queue.append((link, depth + 1))

            time.sleep(self.settings.REQUEST_DELAY)

        self.custody.record(
            "session_complete",
            f"visited={self.stats['pages_visited']} collected={self.stats['collected']} "
            f"errors={self.stats['errors']}",
        )
        return results
