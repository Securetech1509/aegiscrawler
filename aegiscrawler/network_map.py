"""
Network mapping.

Builds a graph in which each unique domain is a node and edges connect domains that
share one or more keyword categories. Node degree and betweenness centrality are used to
identify hubs and bridge domains.
"""

from urllib.parse import urlparse

import networkx as nx


def domain_of(url):
    """Extract the domain (netloc) from a URL."""
    try:
        netloc = urlparse(url).netloc
        return netloc or url
    except Exception:  # noqa: BLE001
        return url


def build_graph(records):
    """
    Build a domain relationship graph. Domains sharing a keyword category are linked;
    edge weight is the number of shared categories.
    """
    # domain -> set of categories
    domain_categories = {}
    for rec in records:
        dom = domain_of(rec.get("source", ""))
        cats = set(rec.get("categories", []))
        domain_categories.setdefault(dom, set()).update(cats)

    graph = nx.Graph()
    for dom, cats in domain_categories.items():
        graph.add_node(dom, categories=list(cats))

    domains = list(domain_categories.keys())
    for i in range(len(domains)):
        for j in range(i + 1, len(domains)):
            shared = domain_categories[domains[i]] & domain_categories[domains[j]]
            if shared:
                graph.add_edge(domains[i], domains[j], weight=len(shared))
    return graph


def graph_metrics(graph):
    """Return degree and betweenness centrality for each node."""
    if graph.number_of_nodes() == 0:
        return {"degree": {}, "betweenness": {}}
    return {
        "degree": dict(graph.degree()),
        "betweenness": nx.betweenness_centrality(graph),
    }


def graph_to_json(graph):
    """Serialise the graph to a JSON-friendly node/edge structure for the dashboard."""
    metrics = graph_metrics(graph)
    nodes = [
        {
            "id": n,
            "degree": metrics["degree"].get(n, 0),
            "betweenness": round(metrics["betweenness"].get(n, 0.0), 4),
            "categories": graph.nodes[n].get("categories", []),
        }
        for n in graph.nodes()
    ]
    edges = [{"source": u, "target": v, "weight": graph[u][v]["weight"]} for u, v in graph.edges()]
    return {"nodes": nodes, "edges": edges}
