import logging
from langgraph.graph import StateGraph, END

from pipeline.state import IRState
from pipeline.nodes import ingestion_node, enrichment_node, triage_node, response_node, reporting_node

logger = logging.getLogger("ir_agent.graph")


def build_ir_graph() -> StateGraph:
    graph = StateGraph(IRState)

    graph.add_node("ingestion", ingestion_node)
    graph.add_node("enrichment", enrichment_node)
    graph.add_node("triage", triage_node)
    graph.add_node("response", response_node)
    graph.add_node("reporting", reporting_node)

    graph.set_entry_point("ingestion")

    graph.add_conditional_edges(
        "ingestion",
        lambda s: "enrichment" if s.get("escalate", False) else "reporting",
    )

    graph.add_edge("enrichment", "triage")

    graph.add_conditional_edges(
        "triage",
        lambda s: "response"
        if (s.get("triage", {}).get("confirmed", False) and s.get("triage", {}).get("severity_score", 0) >= 6)
        else "reporting",
    )

    graph.add_edge("response", "reporting")
    graph.add_edge("reporting", END)

    return graph.compile()


ir_pipeline = build_ir_graph()
