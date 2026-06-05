# AML Graph Monitor

Anti-Money Laundering pattern detection using transaction graph analysis.

Detects suspicious financial crime typologies in a Neo4j property graph
using graph algorithms, community detection, and rule-based pattern matching.

---

## What it detects

| Typology | Description | Regulatory reference |
|---|---|---|
| **Structuring** | Multiple sub-£10,000 transactions to avoid reporting thresholds | MLR 2017, JMLSG Part I 6.3 |
| **Layering** | Rapid hop chains A→B→C→D to obscure fund origin | FATF Recommendation 16 |
| **Circular Flow** | Funds returned to originating account via intermediaries | JMLSG Part I 6.4 |
| **Suspicious Community** | Densely connected account clusters detected via Louvain | FATF Recommendation 20 |

---

## Tech stack

| Layer | Technology |
|---|---|
| Graph database | Neo4j 5.20 |
| Graph algorithms | NetworkX, python-louvain |
| API | FastAPI, Pydantic v2 |
| Dashboard | Streamlit, Plotly, PyVis |
| Logging | structlog (JSON in production) |
| Packaging | Docker, Docker Compose |
| Data generation | Faker, custom synthetic generator |

---

## Architecture

```
Synthetic data generator
        │
        ▼
Neo4j property graph  ◄──── seed_graph.py
  (:Customer)-[:OWNS]->(:Account)-[:SENT]->(:Account)
        │
        ▼
Detection engine
  ├── StructuringDetector   (Cypher + threshold rules)
  ├── LayeringDetector      (Cypher variable-length paths)
  └── CommunityDetector     (NetworkX + Louvain)
        │
        ▼
FastAPI REST service  ──── /detect/all, /detect/structuring, ...
        │
        ▼
Streamlit dashboard   ──── Alert table, graph viz, drill-down
```

---

## Quickstart

### Prerequisites

- Docker and Docker Compose
- Python 3.11+

### Run with Docker Compose

```bash
# Start Neo4j + API + Dashboard
docker compose up --build

# Seed the graph with synthetic data
python scripts/seed_graph.py --clear
```

Services:
- API: http://localhost:8000
- API docs: http://localhost:8000/docs
- Dashboard: http://localhost:8501
- Neo4j Browser: http://localhost:7474

### Run locally

```bash
# Install dependencies
pip install -e ".[dev]"

# Start Neo4j (Docker)
docker run -d --name aml-neo4j -p 7474:7474 -p 7687:7687 \
  -e NEO4J_AUTH=neo4j/amlpassword123 neo4j:5.20

# Seed the graph
python scripts/seed_graph.py --clear

# Start the API
python -m uvicorn aml_graph.api.main:app --reload --port 8000

# Start the dashboard (new terminal)
python -m streamlit run dashboard/app.py
```

---

## API endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Liveness check + Neo4j connectivity |
| POST | `/detect/structuring` | Run structuring detector |
| POST | `/detect/layering` | Run layering + circular flow detector |
| POST | `/detect/community` | Run Louvain community detector |
| POST | `/detect/all` | Run all detectors, return combined summary |

---

## Graph schema

```
(:Customer {customer_id, full_name, country, risk_tier, is_pep})
    │
    [:OWNS]
    │
    ▼
(:Account {account_id, account_type, currency, is_active})
    │
    [:SENT {transaction_id, amount_gbp, type, timestamp,
            is_suspicious, typology, reference}]
    │
    ▼
(:Account)
```

---

## Synthetic dataset

Since real AML transaction data is GDPR-restricted and never publicly
available, this project uses a synthetic generator that injects known
typologies with ground-truth labels.

| Metric | Value |
|---|---|
| Customers | 200 |
| Accounts | ~405 |
| Total transactions | 2,139 |
| Suspicious transactions | 139 (6.5%) |
| Normal transactions | 2,000 |

In production, the detection engine would connect to a live Neo4j instance
fed by a Kafka stream of real-time payment events. The graph algorithms
and Cypher queries are identical — only the ingestion layer differs.

---

## Project structure

```
aml-graph-monitor/
├── aml_graph/
│   ├── data/
│   │   ├── schemas.py          # Pydantic domain models
│   │   └── generator.py        # Synthetic data generator
│   ├── graph/
│   │   └── builder.py          # Neo4j graph loader
│   ├── detection/
│   │   ├── structuring.py      # Structuring detector
│   │   ├── layering.py         # Layering + circular flow detector
│   │   └── community.py        # Louvain community detector
│   ├── api/
│   │   ├── main.py             # FastAPI app
│   │   ├── dependencies.py     # DI container
│   │   └── routers/
│   │       ├── health.py
│   │       └── alerts.py
│   └── monitoring/
│       └── logging_setup.py    # structlog configuration
├── dashboard/
│   └── app.py                  # Streamlit investigator UI
├── scripts/
│   └── seed_graph.py           # One-shot DB seeder
├── Dockerfile
├── Dockerfile.dashboard
├── docker-compose.yml
└── pyproject.toml
```

---

## Regulatory context

This project demonstrates awareness of UK AML regulatory requirements:

- **MLR 2017** (Money Laundering Regulations) — basis for the £10,000 reporting threshold used in structuring detection
- **JMLSG guidance** — customer risk tiering (LOW/MEDIUM/HIGH/PEP) reflected in the data model
- **FATF Recommendations 16 and 20** — wire transfer rules and suspicious transaction reporting
- **FCA Financial Crime Guide** — informs the alert severity framework

---

## Author

Srihari Gutha — MSc Data Science and Analytics, University of Hertfordshire