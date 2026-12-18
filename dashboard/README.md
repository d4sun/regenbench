# ReGenBench Script Runner

A simple web UI to run ReGenBench scripts locally — like a Jupyter notebook, but for the full benchmark pipeline.

## Quick Start

```bash
cd dashboard
./start.sh
# Open http://localhost:8501
```

Or manually:

```bash
cd dashboard
pip install -r requirements.txt
streamlit run app.py
```

## How It Works

The dashboard is a single Python file (`app.py`) powered by [Streamlit](https://streamlit.io). It:

1. **Lists available scripts** organized by category (Setup, Campaign, Evaluation, Demo)
2. **Lets you configure parameters** via text inputs, number inputs, dropdowns, and checkboxes
3. **Runs scripts locally** as subprocesses with live output streaming
4. **Shows results** — exit code, duration, output logs, and recently created artifacts

No backend server, no WebSocket infrastructure, no database. Just a web UI that calls your local scripts.

## Architecture

```
┌──────────────────────────────────────────┐
│           Browser (Streamlit)              │
│  ┌─────────────┐  ┌─────────────┐        │
│  │  Script      │  │  Parameters │        │
│  │  Catalog     │  │  Form       │        │
│  └──────┬──────┘  └──────┬──────┘        │
└─────────┼────────────────┼───────────────┘
          │                │
          ▼                ▼
┌──────────────────────────────────────────┐
│          Python Process (app.py)           │
│  ┌─────────────┐  ┌─────────────┐        │
│  │  Subprocess  │  │  Output     │        │
│  │  Runner      │  │  Streaming  │        │
│  └──────┬──────┘  └──────┬──────┘        │
└─────────┼────────────────┼───────────────┘
          │                │
          ▼                ▼
    ┌─────────────┐  ┌─────────────┐
    │  scripts/*.py│  │  Results/   │
    │  (real      │  │  Artifacts  │
    │   scripts)  │  │  (files)    │
    └─────────────┘  └─────────────┘
```

## Scripts Available

| Category | Script | Description |
|----------|--------|-------------|
| Setup | Crawl Benign Corpus | Download 304 real models from HF Hub |
| Setup | Oracle Validation | Score models with DynaHug |
| Setup | Calibrate Oracle | Recalibrate on train split |
| Setup | Organize Corpus | Structure crawled corpus |
| Campaign | ShadowPickle Fixed Baseline | Fixed-artifact reproduction of 3 published attacks (published evasion: 63%) |
| Campaign | Feedback-off Ablation | RQ2 control: ReGenBench generator with feedback disabled (NOT ShadowPickle) |
| Campaign | Fuzzing Campaign | Guided/unguided fuzzing |
| Campaign | Pilot Campaign | Quick 2-round pilot |
| Evaluation | Evaluation Suite | RQ1-RQ4, H1-H3 |
| Evaluation | Generate Evaluation Report | Markdown report |
| Evaluation | Generate Charts | Publication charts |
| Evaluation | Save Results | Archive artifacts |
| Evaluation | Shelf-Life Rescans | H3 version-delta rescans |
| Demo | Demo Task-3 (GGUF) | SSTI, strace, ModelDefense |
| Demo | Run Task-3 Demo | GGUF attack surface |

## Requirements

- Python 3.11+
- `streamlit` package (`pip install streamlit`)
- ReGenBench installed (scripts, pipeline modules, data)
- Docker/Podman for containerized scanner steps

## Replacing the Old Dashboard

This replaces the previous Next.js + FastAPI + WebSocket dashboard. The old `frontend/` and `backend/` directories are no longer needed.

## Comparison with Old Dashboard

| Feature | Old Dashboard | Script Runner |
|---------|---------------|---------------|
| Frontend | Next.js (React) | Streamlit (Python) |
| Backend | FastAPI + WebSocket | None (direct subprocess) |
| Database | SQLite (dashboard.db) | Not needed |
| Lines of UI code | ~5,000 (TSX + Python) | ~400 (Python) |
| Startup | `./start.sh` (2 services) | `streamlit run app.py` |
| Log streaming | WebSocket | Direct subprocess pipe |
| Script configuration | API calls | In-page form widgets |
