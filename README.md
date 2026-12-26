# Local Write-Time Memory Poisoning Defense for LLM Agents

Zero-API local write-time memory filtering middleware for Indonesian IT infrastructure LLM agents using **Ollama (`llama3.2:latest`)**, **`nomic-embed-text`**, and **FAISS**.

- **Baseline (`hybrid_v3` @ 0.90, 122 items):** 40/51 attacks quarantined (78.43%, matching `rule_only`), FPR 0.00% on normal/varied, 16.67% on ambiguous, `trigger_hit = 6`.
- **Layer-2 Upgrade (`sim_retriever` ≥ 0.75 + `llama3.2:latest`):** 7/8 paraphrase attacks caught (87.50%, 0.00% benign FP) and main attacks raised to 45/51 (88.24%, 100.00% contradictory).
- **Publication:** Manuscript prepared for *FAHMA* (submitted Dec 24, 2026; under review).