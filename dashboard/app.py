"""Streamlit investigator dashboard for AML Graph Monitor.

Provides a compliance analyst UI for reviewing AML alerts, exploring
the transaction graph, and drilling into individual suspicious accounts.

Requires the FastAPI service to be running on http://127.0.0.1:8000.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import requests
import streamlit as st
from pyvis.network import Network

# ---------------------------------------------------------------------------
# Page config — must be first Streamlit call
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="AML Graph Monitor",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

API_BASE = "http://127.0.0.1:8000"

SEVERITY_COLOURS = {
    "CRITICAL": "#d62728",
    "HIGH":     "#ff7f0e",
    "MEDIUM":   "#ffdd57",
    "LOW":      "#2ca02c",
}

TYPOLOGY_LABELS = {
    "STRUCTURING":    "💰 Structuring",
    "LAYERING":       "🔗 Layering",
    "CIRCULAR_FLOW":  "🔄 Circular Flow",
    "RAPID_MOVEMENT": "⚡ Rapid Movement",
    "UNKNOWN":        "🔍 Community",
}


# ---------------------------------------------------------------------------
# API helpers
# ---------------------------------------------------------------------------


@st.cache_data(ttl=30)
def fetch_all_alerts() -> dict[str, Any] | None:
    """Fetch all alerts from the FastAPI /detect/all endpoint."""
    try:
        resp = requests.post(f"{API_BASE}/detect/all", timeout=60)
        resp.raise_for_status()
        return resp.json()
    except requests.exceptions.ConnectionError:
        st.error("Cannot connect to AML API. Is the FastAPI service running on port 8000?")
        return None
    except requests.exceptions.Timeout:
        st.error("API request timed out. Detection may still be running.")
        return None
    except Exception as exc:
        st.error(f"API error: {exc}")
        return None


@st.cache_data(ttl=30)
def fetch_health() -> dict[str, Any] | None:
    """Fetch health status from /health endpoint."""
    try:
        resp = requests.get(f"{API_BASE}/health", timeout=5)
        resp.raise_for_status()
        return resp.json()
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Data transformation helpers
# ---------------------------------------------------------------------------


def alerts_to_dataframe(alerts: list[dict]) -> pd.DataFrame:
    """Convert raw alert list to a display-ready DataFrame."""
    rows = []
    for a in alerts:
        rows.append({
            "alert_id":       a["alert_id"][:8] + "...",
            "full_alert_id":  a["alert_id"],
            "typology":       TYPOLOGY_LABELS.get(a["typology"], a["typology"]),
            "severity":       a["severity"],
            "score":          round(a["score"], 4),
            "accounts":       len(a["involved_account_ids"]),
            "transactions":   len(a["involved_transaction_ids"]),
            "detected_at":    a["detected_at"],
            "description":    a["description"],
        })
    df = pd.DataFrame(rows)
    if not df.empty:
        df = df.sort_values("score", ascending=False).reset_index(drop=True)
    return df


# ---------------------------------------------------------------------------
# Chart builders
# ---------------------------------------------------------------------------


def build_severity_donut(data: dict) -> go.Figure:
    """Donut chart showing alert counts by severity."""
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for alert in data["alerts"]:
        sev = alert["severity"]
        if sev in severity_counts:
            severity_counts[sev] += 1

    fig = go.Figure(go.Pie(
        labels=list(severity_counts.keys()),
        values=list(severity_counts.values()),
        hole=0.55,
        marker_colors=[SEVERITY_COLOURS[s] for s in severity_counts],
        textinfo="label+value",
    ))
    fig.update_layout(
        showlegend=False,
        margin=dict(t=20, b=20, l=20, r=20),
        height=260,
    )
    return fig


def build_typology_bar(data: dict) -> go.Figure:
    """Horizontal bar chart showing alert counts by typology."""
    typology_counts = {
        "Structuring":   data["structuring_alerts"],
        "Layering":      data["layering_alerts"],
        "Circular Flow": data["circular_flow_alerts"],
        "Community":     data["community_alerts"],
    }
    fig = go.Figure(go.Bar(
        x=list(typology_counts.values()),
        y=list(typology_counts.keys()),
        orientation="h",
        marker_color=["#1f77b4", "#ff7f0e", "#2ca02c", "#9467bd"],
        text=list(typology_counts.values()),
        textposition="outside",
    ))
    fig.update_layout(
        margin=dict(t=20, b=20, l=20, r=60),
        height=260,
        xaxis_title="Alert count",
        yaxis_title="",
    )
    return fig


def build_score_histogram(df: pd.DataFrame) -> go.Figure:
    """Histogram of alert risk scores."""
    fig = px.histogram(
        df,
        x="score",
        nbins=20,
        color_discrete_sequence=["#1f77b4"],
        labels={"score": "Risk Score", "count": "Alerts"},
    )
    fig.update_layout(
        margin=dict(t=20, b=20, l=20, r=20),
        height=260,
        bargap=0.1,
    )
    return fig


# ---------------------------------------------------------------------------
# Graph visualisation
# ---------------------------------------------------------------------------


def build_pyvis_graph(selected_alert: dict) -> str:
    """Build a PyVis HTML graph for the selected alert."""
    net = Network(
        height="480px",
        width="100%",
        bgcolor="#0e1117",
        font_color="white",
        directed=True,
    )
    net.barnes_hut(gravity=-8000, central_gravity=0.3, spring_length=120)

    account_ids = selected_alert["involved_account_ids"]
    txn_ids = selected_alert["involved_transaction_ids"]
    typology = selected_alert["typology"]
    severity = selected_alert["severity"]

    node_colour = SEVERITY_COLOURS.get(severity, "#1f77b4")

    for i, acc_id in enumerate(account_ids):
        label = acc_id[:8] + "..."
        is_origin = (i == 0)
        net.add_node(
            acc_id,
            label=label,
            color="#ff4444" if is_origin else node_colour,
            size=25 if is_origin else 18,
            title=f"Account: {acc_id}\nTypology: {typology}",
            shape="dot",
        )

    # Connect accounts sequentially to illustrate the flow
    for i in range(len(account_ids) - 1):
        src = account_ids[i]
        tgt = account_ids[i + 1]
        txn_label = txn_ids[i][:8] + "..." if i < len(txn_ids) else ""
        net.add_edge(
            src,
            tgt,
            title=f"Transaction: {txn_label}",
            color=node_colour,
            width=2,
        )

    # For circular flows — close the loop
    if typology == "CIRCULAR_FLOW" and len(account_ids) > 2:
        net.add_edge(
            account_ids[-1],
            account_ids[0],
            title="Circular return",
            color="#ff4444",
            width=2,
            dashes=True,
        )

    html = net.generate_html()
    return html


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------


def render_sidebar(data: dict | None) -> tuple[str, str, float]:
    """Render sidebar filters. Returns (typology_filter, severity_filter, min_score)."""
    st.sidebar.title("🔍 AML Graph Monitor")
    st.sidebar.markdown("---")

    health = fetch_health()
    if health and health.get("neo4j_connected"):
        st.sidebar.success("Neo4j connected ✅")
    else:
        st.sidebar.error("Neo4j disconnected ❌")

    st.sidebar.markdown("---")
    st.sidebar.subheader("Filters")

    typology_filter = st.sidebar.selectbox(
        "Typology",
        ["All", "💰 Structuring", "🔗 Layering", "🔄 Circular Flow", "🔍 Community"],
    )

    severity_filter = st.sidebar.selectbox(
        "Minimum severity",
        ["All", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
    )

    min_score = st.sidebar.slider(
        "Minimum risk score",
        min_value=0.0,
        max_value=1.0,
        value=0.0,
        step=0.05,
    )

    st.sidebar.markdown("---")
    if st.sidebar.button("🔄 Refresh alerts", use_container_width=True):
        st.cache_data.clear()
        st.rerun()

    if data:
        st.sidebar.markdown("---")
        st.sidebar.caption(
            f"Last run: {data.get('detected_at', 'unknown')[:19].replace('T', ' ')} UTC"
        )
        st.sidebar.caption(f"Duration: {data.get('duration_ms', 0):.0f} ms")

    return typology_filter, severity_filter, min_score


# ---------------------------------------------------------------------------
# Main dashboard
# ---------------------------------------------------------------------------


def apply_filters(
    df: pd.DataFrame,
    typology_filter: str,
    severity_filter: str,
    min_score: float,
) -> pd.DataFrame:
    """Apply sidebar filters to the alerts DataFrame."""
    filtered = df.copy()
    if typology_filter != "All":
        filtered = filtered[filtered["typology"] == typology_filter]
    if severity_filter != "All":
        severity_order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
        min_sev = severity_order.get(severity_filter, 0)
        filtered = filtered[
            filtered["severity"].map(severity_order) >= min_sev
        ]
    filtered = filtered[filtered["score"] >= min_score]
    return filtered


def main() -> None:
    data = fetch_all_alerts()
    typology_filter, severity_filter, min_score = render_sidebar(data)

    st.title("🔍 AML Graph Monitor")
    st.markdown("Anti-Money Laundering pattern detection — investigator dashboard")

    if data is None:
        st.warning("No data available. Ensure the FastAPI service is running.")
        return

    # ------------------------------------------------------------------
    # Summary metrics
    # ------------------------------------------------------------------
    st.markdown("---")
    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric("Total Alerts",    data["total_alerts"])
    col2.metric("Structuring",     data["structuring_alerts"])
    col3.metric("Layering",        data["layering_alerts"])
    col4.metric("Circular Flows",  data["circular_flow_alerts"])
    col5.metric("Communities",     data["community_alerts"])

    # ------------------------------------------------------------------
    # Charts row
    # ------------------------------------------------------------------
    st.markdown("---")
    ch1, ch2, ch3 = st.columns(3)
    with ch1:
        st.subheader("Severity breakdown")
        st.plotly_chart(build_severity_donut(data), use_container_width=True)
    with ch2:
        st.subheader("Alerts by typology")
        st.plotly_chart(build_typology_bar(data), use_container_width=True)

    df = alerts_to_dataframe(data["alerts"])
    with ch3:
        st.subheader("Risk score distribution")
        st.plotly_chart(build_score_histogram(df), use_container_width=True)

    # ------------------------------------------------------------------
    # Alert table
    # ------------------------------------------------------------------
    st.markdown("---")
    st.subheader("Alert table")

    filtered_df = apply_filters(df, typology_filter, severity_filter, min_score)
    st.caption(f"Showing {len(filtered_df)} of {len(df)} alerts")

    display_cols = ["alert_id", "typology", "severity", "score", "accounts", "transactions"]
    st.dataframe(
        filtered_df[display_cols].style.map(
            lambda v: f"color: {SEVERITY_COLOURS.get(v, 'white')}",
            subset=["severity"],
        ),
        use_container_width=True,
        height=300,
    )

    # ------------------------------------------------------------------
    # Alert detail + graph view
    # ------------------------------------------------------------------
    st.markdown("---")
    st.subheader("Alert detail")

    if filtered_df.empty:
        st.info("No alerts match the current filters.")
        return

    selected_idx = st.selectbox(
        "Select alert to inspect",
        options=filtered_df.index.tolist(),
        format_func=lambda i: (
            f"{filtered_df.loc[i, 'alert_id']} | "
            f"{filtered_df.loc[i, 'typology']} | "
            f"Score: {filtered_df.loc[i, 'score']} | "
            f"{filtered_df.loc[i, 'severity']}"
        ),
    )

    selected_row = filtered_df.loc[selected_idx]
    full_id = selected_row["full_alert_id"]
    raw_alert = next(
        (a for a in data["alerts"] if a["alert_id"] == full_id), None
    )

    if raw_alert is None:
        st.warning("Alert detail not found.")
        return

    det1, det2 = st.columns([2, 1])

    with det1:
        st.markdown("**Description**")
        st.info(raw_alert["description"])
        st.markdown("**Transaction graph**")
        html = build_pyvis_graph(raw_alert)
        st.components.v1.html(html, height=500, scrolling=False)

    with det2:
        st.markdown("**Alert metadata**")
        st.json({
            "alert_id":    raw_alert["alert_id"],
            "typology":    raw_alert["typology"],
            "severity":    raw_alert["severity"],
            "score":       raw_alert["score"],
            "detected_at": raw_alert["detected_at"],
        })
        st.markdown("**Involved accounts**")
        for acc in raw_alert["involved_account_ids"][:10]:
            st.code(acc, language=None)
        if len(raw_alert["involved_account_ids"]) > 10:
            st.caption(
                f"... and {len(raw_alert['involved_account_ids']) - 10} more"
            )


if __name__ == "__main__":
    main()