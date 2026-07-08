"""
Local dashboard.

Serves the AegisCrawler console with four views: Live Collection, Live Extraction,
Structured Records, and Co-occurrence. The dashboard reads from the stored dataset and
presents the same interface used throughout the thesis figures.
"""

import os
from flask import Flask, render_template, jsonify, request

from . import storage, nlp, network_map


def create_app(settings, sample_records=None):
    app = Flask(__name__)

    def get_records():
        """Return stored records, or bundled sample records in demo mode."""
        if sample_records is not None:
            return sample_records
        return storage.load_jsonl(settings.JSONL_FILE)

    @app.route("/")
    def index():
        return render_template("dashboard.html")

    @app.route("/api/records")
    def api_records():
        records = get_records()
        keyword = request.args.get("keyword", "").lower().strip()
        if keyword:
            records = [
                r for r in records
                if keyword in " ".join(r.get("keyword_hits", [])).lower()
                or keyword in r.get("title", "").lower()
            ]
        return jsonify(records)

    @app.route("/api/summary")
    def api_summary():
        records = get_records()
        tf = nlp.term_frequency(records, settings.KEYWORD_CATEGORIES)
        sources = {r.get("source", "") for r in records}
        return jsonify({
            "total_records": len(records),
            "unique_sources": len(sources),
            "categories": tf,
            "hashed": len(records),
        })

    @app.route("/api/cooccurrence")
    def api_cooccurrence():
        records = get_records()
        co = nlp.co_occurrence(records)
        pairs = [
            {"a": a, "b": b, "count": c}
            for (a, b), c in sorted(co.items(), key=lambda kv: -kv[1])
        ]
        return jsonify(pairs)

    @app.route("/api/network")
    def api_network():
        records = get_records()
        graph = network_map.build_graph(records)
        return jsonify(network_map.graph_to_json(graph))

    return app
