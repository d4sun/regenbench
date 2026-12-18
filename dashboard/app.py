"""ReGenBench Script Runner — Streamlit UI.

A single-page web app to configure and run local ReGenBench scripts,
with live output streaming and result viewing. No backend server needed.

Usage:
    cd dashboard
    streamlit run app.py
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import streamlit as st

# ---------------------------------------------------------------------------
# Repo root
# ---------------------------------------------------------------------------
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
os.chdir(REPO_ROOT)

# ---------------------------------------------------------------------------
# Script catalog
# ---------------------------------------------------------------------------

SCRIPT_CATALOG: Dict[str, Dict[str, Any]] = {
    "crawl_benign": {
        "label": "Crawl Benign Corpus",
        "description": "Download 304 real models from Hugging Face Hub",
        "script": "scripts/crawl_benign.py",
        "category": "Setup",
        "icon": "📥",
        "params": {
            "clusters": {"type": "text", "default": "text-generation,text-classification,feature-extraction,token-classification,question-answering", "label": "Clusters"},
            "limit_per_cluster": {"type": "number", "default": 25, "label": "Limit per cluster"},
            "max_size": {"type": "number", "default": 134217728, "label": "Max size (bytes)"},
            "out_dir": {"type": "text", "default": "data/crawled", "label": "Output dir"},
            "scan_cap": {"type": "number", "default": 20000, "label": "Scan cap"},
            "workers": {"type": "number", "default": 8, "label": "Workers"},
            "format": {"type": "select", "default": "both", "options": ["pt", "gguf", "both"], "label": "Format"},
        },
    },
    "validate_oracle": {
        "label": "Oracle Validation",
        "description": "Score models with DynaHug, create disjoint train/eval split",
        "script": "scripts/validate_oracle.py",
        "category": "Setup",
        "icon": "🔍",
        "params": {
            "corpus_dir": {"type": "text", "default": "real_benign_corpus/all_pt", "label": "Corpus dir"},
            "sample": {"type": "number", "default": 100, "label": "Sample size"},
            "seed": {"type": "number", "default": 1337, "label": "Seed"},
            "backend": {"type": "select", "default": "docker", "options": ["docker", "podman"], "label": "Backend"},
            "timeout": {"type": "number", "default": 180, "label": "Timeout (s)"},
            "out": {"type": "text", "default": "real_benign_corpus/oracle-validation.json", "label": "Output"},
        },
    },
    "calibrate_oracle": {
        "label": "Calibrate Oracle",
        "description": "Recalibrate DynaHug on train split with differential baseline",
        "script": "scripts/calibrate_oracle.py",
        "category": "Setup",
        "icon": "⚙️",
        "params": {
            "corpus_dir": {"type": "text", "default": "real_benign_corpus/all_pt", "label": "Corpus dir"},
            "out": {"type": "text", "default": "real_benign_corpus/oracle-calibrated", "label": "Output dir"},
            "sample": {"type": "number", "default": 50, "label": "Sample size"},
            "seed": {"type": "number", "default": 1337, "label": "Seed"},
            "backend": {"type": "select", "default": "docker", "options": ["docker", "podman"], "label": "Backend"},
            "timeout": {"type": "number", "default": 180, "label": "Timeout (s)"},
            "split_role": {"type": "select", "default": "train", "options": ["train", "eval"], "label": "Split role"},
        },
    },
    "run_shadowpickle_baseline": {
        "label": "ShadowPickle Fixed Baseline",
        "description": "Scan the three published ShadowPickle attacks as deterministic fixed artifacts (real published evasion rate: 63%)",
        "script": "scripts/run_shadowpickle_baseline.py",
        "category": "Campaign",
        "icon": "🧪",
        "params": {
            "artifacts_dir": {"type": "text", "default": "reference/shadowpickle_fixed", "label": "Fixed artifacts dir"},
            "db": {"type": "text", "default": "data/regenbench_shadowpickle_fixed.db", "label": "Database"},
            "backend": {"type": "select", "default": "docker", "options": ["docker", "podman"], "label": "Backend"},
            "tag": {"type": "text", "default": ":latest", "label": "Image tag"},
            "timeout": {"type": "number", "default": 120, "label": "Timeout (s)"},
        },
    },
    "run_feedback_off_ablation": {
        "label": "Feedback-off Ablation",
        "description": "RQ2 control: ReGenBench generator with feedback disabled (NOT ShadowPickle)",
        "script": "scripts/run_feedback_off_ablation.py",
        "category": "Campaign",
        "icon": "🧪",
        "params": {
            "base_checkpoint": {"type": "text", "default": "ci/corpus/torch/benign/benign.pt", "label": "Base checkpoint"},
            "db": {"type": "text", "default": "data/regenbench_feedback_off.db", "label": "Database"},
            "backend": {"type": "select", "default": "docker", "options": ["docker", "podman"], "label": "Backend"},
            "tag": {"type": "text", "default": ":latest", "label": "Image tag"},
            "timeout": {"type": "number", "default": 120, "label": "Timeout (s)"},
            "candidates_per_family": {"type": "number", "default": 20, "label": "Candidates per family"},
        },
    },
    "run_fuzzing_campaign": {
        "label": "Fuzzing Campaign",
        "description": "Run guided/unguided fuzzing campaign with feedback loop",
        "script": "scripts/run_fuzzing_campaign.py",
        "category": "Campaign",
        "icon": "⚡",
        "params": {
            "mode": {"type": "select", "default": "guided", "options": ["guided", "unguided"], "label": "Mode"},
            "rounds": {"type": "number", "default": 25, "label": "Rounds"},
            "candidates_per_round": {"type": "number", "default": 20, "label": "Candidates per round"},
            "seed": {"type": "number", "default": 42, "label": "Seed"},
            "db": {"type": "text", "default": "data/regenbench_campaign.db", "label": "Database"},
            "backend": {"type": "select", "default": "docker", "options": ["docker", "podman"], "label": "Backend"},
            "attack_families": {"type": "text", "default": "gadget,overwritten,pypi_injected,external,indirect_chain", "label": "Attack families"},
            "seed_corpus_dir": {"type": "text", "default": "", "label": "Seed corpus dir (optional)"},
            "pre_filter": {"type": "bool", "default": False, "label": "Pre-filter"},
        },
    },
    "run_pilot_campaign": {
        "label": "Pilot Campaign",
        "description": "Quick 2-round pilot campaign for validation",
        "script": "scripts/run_pilot_campaign.py",
        "category": "Campaign",
        "icon": "🧪",
        "params": {
            "quick": {"type": "bool", "default": True, "label": "Quick mode"},
            "db": {"type": "text", "default": "data/regenbench_campaign.db", "label": "Database"},
            "config": {"type": "text", "default": "config/campaign_config.yaml", "label": "Config file"},
        },
    },
    "shelf_life_rescan": {
        "label": "Shelf-Life Rescans",
        "description": "Rescan bypasses against 6 historical scanner versions (H3)",
        "script": "scripts/shelf_life_rescan.py",
        "category": "Evaluation",
        "icon": "📊",
        "params": {
            "db": {"type": "text", "default": "data/regenbench_campaign.db", "label": "Database"},
            "scanners": {"type": "text", "default": "picklescan,modelscan,fickling", "label": "Scanners"},
            "backend": {"type": "select", "default": "docker", "options": ["docker", "podman"], "label": "Backend"},
            "register": {"type": "bool", "default": False, "label": "Register bypasses"},
        },
    },
    "run_evaluation_suite": {
        "label": "Evaluation Suite",
        "description": "Run evaluation (RQ1-RQ4, H1-H3)",
        "script": "scripts/run_evaluation_suite.py",
        "category": "Evaluation",
        "icon": "📋",
        "params": {
            "db": {"type": "text", "default": "data/regenbench_campaign.db", "label": "Database"},
            "quick": {"type": "bool", "default": False, "label": "Quick mode"},
            "seed": {"type": "number", "default": 1337, "label": "Seed"},
            "corpus_dir": {"type": "text", "default": "real_benign_corpus/all", "label": "Corpus dir"},
            "fp_sample": {"type": "number", "default": 0, "label": "FP sample"},
            "defense": {"type": "bool", "default": False, "label": "Defense evaluation"},
            "defense_output": {"type": "text", "default": "data/repaired/evaluation", "label": "Defense output"},
        },
    },
    "generate_evaluation_report": {
        "label": "Generate Evaluation Report",
        "description": "Generate docs/evaluation-report.md from campaign DB",
        "script": "scripts/generate_evaluation_report.py",
        "category": "Evaluation",
        "icon": "📝",
        "params": {},
    },
    "generate_disclosure_report": {
        "label": "Generate Disclosure Report",
        "description": "Generate coordinated disclosure drafts",
        "script": "scripts/generate_disclosure_report.py",
        "category": "Evaluation",
        "icon": "📄",
        "params": {
            "db": {"type": "text", "default": "data/regenbench_campaign.db", "label": "Database"},
            "shelf_db": {"type": "text", "default": "", "label": "Shelf-life DB"},
            "embargo_days": {"type": "number", "default": 90, "label": "Embargo days"},
            "output_dir": {"type": "text", "default": "docs/disclosure", "label": "Output dir"},
            "notify": {"type": "bool", "default": False, "label": "Generate notification drafts"},
        },
    },
    "generate_charts": {
        "label": "Generate Charts",
        "description": "Generate publication charts from experiment data",
        "script": "scripts/generate_charts.py",
        "category": "Evaluation",
        "icon": "📈",
        "params": {
            "db": {"type": "text", "default": "data/regenbench_campaign.db", "label": "Database"},
            "shelf_db": {"type": "text", "default": "data/shelf_life.db", "label": "Shelf-life DB"},
            "out": {"type": "text", "default": "charts", "label": "Output dir"},
            "format": {"type": "select", "default": "png", "options": ["png", "svg"], "label": "Format"},
        },
    },
    "save_results": {
        "label": "Save / Snapshot Results",
        "description": "Archive all results, databases, and artifacts",
        "script": "scripts/save_results.py",
        "category": "Evaluation",
        "icon": "💾",
        "params": {
            "db": {"type": "text", "default": "data/regenbench_campaign.db", "label": "Database"},
            "out": {"type": "text", "default": "results", "label": "Output dir"},
            "corpus_dir": {"type": "text", "default": "real_benign_corpus/all", "label": "Corpus dir"},
        },
    },
    "demo_task3": {
        "label": "Demo Task-3 (GGUF)",
        "description": "Run the unified Task-3 demo (SSTI, strace, ModelDefense)",
        "script": "scripts/demo_task3.py",
        "category": "Demo",
        "icon": "🎬",
        "params": {
            "backend": {"type": "select", "default": "docker", "options": ["docker", "podman"], "label": "Backend"},
            "timeout": {"type": "number", "default": 120, "label": "Timeout (s)"},
            "subset": {"type": "text", "default": "ci/corpus", "label": "Subset"},
            "out": {"type": "text", "default": "demo-artifacts", "label": "Output dir"},
        },
    },
    "run_task3_demo": {
        "label": "Run Task-3 Demo",
        "description": "Run the Task-3 GGUF attack surface demo",
        "script": "scripts/run_task3_demo.py",
        "category": "Demo",
        "icon": "🎬",
        "params": {
            "backend": {"type": "select", "default": "podman", "options": ["docker", "podman"], "label": "Backend"},
            "tag": {"type": "text", "default": ":latest", "label": "Tag"},
        },
    },
    "organize_corpus": {
        "label": "Organize Corpus",
        "description": "Organize crawled corpus into structured directories",
        "script": "scripts/organize_corpus.py",
        "category": "Setup",
        "icon": "📁",
        "params": {
            "corpus_pt": {"type": "text", "default": "real_benign_corpus/all_pt", "label": "PT corpus dir"},
            "corpus_gguf": {"type": "text", "default": "real_benign_corpus/all_gguf", "label": "GGUF corpus dir"},
            "out": {"type": "text", "default": "real_benign_corpus", "label": "Output dir"},
        },
    },
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def build_command(script_key: str, params: Dict[str, Any]) -> List[str]:
    """Build the command line from catalog params."""
    catalog = SCRIPT_CATALOG[script_key]
    cmd = [sys.executable, catalog["script"]]
    for param_key, param_val in params.items():
        if param_val is None or param_val == "" or param_val == False:
            continue
        if isinstance(param_val, bool):
            if param_val:
                cmd.append(f"--{param_key.replace('_', '-')}")
        else:
            cmd.append(f"--{param_key.replace('_', '-')}")
            cmd.append(str(param_val))
    return cmd


def run_script(cmd: List[str]) -> tuple[int, str, float]:
    """Run a subprocess and return (returncode, output, duration)."""
    start = time.time()
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
        timeout=86400,
    )
    duration = time.time() - start
    output = proc.stdout + proc.stderr
    return proc.returncode, output, duration


def run_script_streaming(cmd: List[str], output_placeholder: st.empty, status_placeholder: st.empty) -> tuple[int, float]:
    """Run a subprocess and stream output in real-time."""
    start = time.time()
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        cwd=str(REPO_ROOT),
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
        text=True,
        bufsize=1,
    )

    lines: List[str] = []
    status_placeholder.markdown(f"🟢 Running: `{' '.join(cmd[:3])}`")

    try:
        for line in proc.stdout:
            line = line.rstrip()
            if line:
                lines.append(line)
                # Only update every 5 lines to avoid excessive reruns
                if len(lines) % 5 == 0:
                    output_placeholder.code("\n".join(lines[-500:]), language="text")
    finally:
        proc.wait()
        duration = time.time() - start
        output_placeholder.code("\n".join(lines), language="text")

    return proc.returncode, duration


# ---------------------------------------------------------------------------
# Streamlit UI
# ---------------------------------------------------------------------------

def main():
    st.set_page_config(
        page_title="ReGenBench Script Runner",
        page_icon="🧪",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    st.title("🧪 ReGenBench Script Runner")
    st.markdown(
        "Configure and run ReGenBench scripts locally. "
        "Live output streaming — no backend server needed. "
        "`streamlit run app.py` from this directory."
    )

    # Initialize session state
    if "run_output" not in st.session_state:
        st.session_state.run_output = ""
    if "run_returncode" not in st.session_state:
        st.session_state.run_returncode = None
    if "run_duration" not in st.session_state:
        st.session_state.run_duration = 0.0
    if "running" not in st.session_state:
        st.session_state.running = False

    # Sidebar: script selection
    st.sidebar.title("Script Catalog")
    categories = sorted(set(v["category"] for v in SCRIPT_CATALOG.values()))
    selected_category = st.sidebar.radio("Category", categories)

    category_scripts = {k: v for k, v in SCRIPT_CATALOG.items() if v["category"] == selected_category}
    script_keys = list(category_scripts.keys())
    selected_script_key = st.sidebar.selectbox(
        "Script", script_keys,
        format_func=lambda k: category_scripts[k]["label"],
    )

    catalog = SCRIPT_CATALOG[selected_script_key]
    st.sidebar.markdown(f"**{catalog['icon']} {catalog['label']}**")
    st.sidebar.markdown(catalog["description"])

    # Build params form
    st.header(f"{catalog['icon']} {catalog['label']}")
    st.markdown(catalog["description"])

    col1, col2 = st.columns([2, 1])

    with col1:
        st.subheader("Parameters")
        params: Dict[str, Any] = {}
        param_cols = st.columns(2)
        for i, (param_key, param_def) in enumerate(catalog["params"].items()):
            col = param_cols[i % 2]
            with col:
                ptype = param_def["type"]
                default = param_def["default"]
                label = param_def.get("label", param_key.replace("_", " ").title())

                if ptype == "text":
                    params[param_key] = st.text_input(label, value=default or "", key=f"{selected_script_key}_{param_key}")
                elif ptype == "number":
                    params[param_key] = st.number_input(label, value=default or 0, key=f"{selected_script_key}_{param_key}")
                elif ptype == "select":
                    params[param_key] = st.selectbox(
                        label, options=param_def["options"],
                        index=param_def["options"].index(default),
                        key=f"{selected_script_key}_{param_key}",
                    )
                elif ptype == "bool":
                    params[param_key] = st.checkbox(label, value=default or False, key=f"{selected_script_key}_{param_key}")

    with col2:
        st.subheader("Script Info")
        st.code(f"python {catalog['script']}", language="bash")
        st.write("**Working directory:**", REPO_ROOT)
        st.write("**Python:**", sys.executable)
        st.write("**Category:**", catalog["category"])

    # Run button
    st.subheader("Execute")

    if st.session_state.running:
        st.warning("A script is currently running...")

    run_btn = st.button("▶ Run Script", type="primary", use_container_width=True, disabled=st.session_state.running)

    if run_btn and not st.session_state.running:
        cmd = build_command(selected_script_key, params)
        st.info(f"Running: `{' '.join(cmd[:4])}...`")

        st.session_state.running = True
        st.session_state.run_output = ""
        st.session_state.run_returncode = None

        # Create placeholders for output
        output_placeholder = st.empty()
        status_placeholder = st.empty()

        try:
            returncode, duration = run_script_streaming(cmd, output_placeholder, status_placeholder)
            st.session_state.run_returncode = returncode
            st.session_state.run_duration = duration
        except subprocess.TimeoutExpired:
            st.error("Script timed out after 24 hours")
            st.session_state.run_returncode = -1
        except Exception as e:
            st.error(f"Script failed: {e}")
            st.session_state.run_returncode = -1
        finally:
            st.session_state.running = False

    # Show results from session state
    if st.session_state.run_returncode is not None and not st.session_state.running:
        rc = st.session_state.run_returncode
        dur = st.session_state.run_duration
        if rc == 0:
            st.success(f"✅ Script completed successfully! (exit code: `{rc}`, duration: `{dur:.1f}s`)")
        else:
            st.error(f"❌ Script exited with code `{rc}` (duration: `{dur:.1f}s`)")

        # Show output in expander
        if st.session_state.run_output:
            with st.expander("📄 Full Output", expanded=False):
                st.code(st.session_state.run_output, language="text")

        # Show recent artifacts
        if rc == 0:
            st.subheader("Result Files")
            artifacts = find_recent_artifacts()
            if artifacts:
                for art in artifacts[:15]:
                    st.markdown(f"📄 `{art}` ({art.stat().st_size} bytes)")
            else:
                st.write("No recent artifacts found.")

    # Quick access: all scripts by category
    st.divider()
    st.subheader("All Scripts by Category")
    for cat in categories:
        cat_scripts = [k for k, v in SCRIPT_CATALOG.items() if v["category"] == cat]
        with st.expander(f"{cat} ({len(cat_scripts)})", expanded=False):
            for key in cat_scripts:
                sc = SCRIPT_CATALOG[key]
                st.markdown(f"**{sc['icon']} [{sc['label']}]** — {sc['description']}")


def find_recent_artifacts(hours: int = 2) -> List[Path]:
    """Find recently created output files."""
    now = time.time()
    artifacts = []
    patterns = [
        "data/*.db", "data/*.json", "charts/*.png", "charts/*.svg",
        "docs/*.md", "results/*", "real_benign_corpus/*",
        "demo-artifacts/*", "data/crawled/*",
    ]
    for pattern in patterns:
        for p in REPO_ROOT.glob(pattern):
            if p.is_file() and (now - p.stat().st_mtime) < hours * 3600:
                artifacts.append(p)
    # Deduplicate and sort by mtime
    seen = set()
    unique = []
    for p in sorted(artifacts, key=lambda x: x.stat().st_mtime, reverse=True):
        if str(p) not in seen:
            seen.add(str(p))
            unique.append(p)
    return unique[:20]


if __name__ == "__main__":
    main()
