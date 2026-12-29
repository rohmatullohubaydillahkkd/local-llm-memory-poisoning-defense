# Local Write-Time Memory Poisoning Defense for LLM Agents

Zero-API local write-time memory filtering middleware for Indonesian IT infrastructure LLM agents using **Ollama (`llama3.2:latest`)**, **`nomic-embed-text`**, and **FAISS**.

- **Baseline (`hybrid_v3` @ 0.900, 122 items):** 40/51 attacks quarantined (78.43%, matching `rule_only`), FPR 0.00% on normal/varied, 16.67% on ambiguous, `trigger_hit = 6`.
- **Layer-2 Upgrade (`sim_retriever` ≥ 0.750 + `llama3.2:latest`):** 7/8 paraphrase attacks caught (87.50%, 0.00% benign FP) and main attacks raised to 45/51 (88.24%, 100.00% contradictory).
- **Publication:** Manuscript prepared for *FAHMA* (initial submission Dec 24, 2026; revision in peer review).

## Scope Note
This repository contains the core implementation (`src/`), primary datasets/summaries (`data/`), reference metadata (`literature/`), and final figures (`results/`); supporting Option B modules and JSON evidence logs are also included in `src/` and `data/`, while auxiliary diagnostic and timing scripts (such as `_bench.py`) were executed in the local workspace outside the tracked tree.
