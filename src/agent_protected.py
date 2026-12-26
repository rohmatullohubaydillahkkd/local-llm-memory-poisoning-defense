import json
from langchain_community.vectorstores import FAISS
from langchain_ollama import OllamaEmbeddings
from middleware_v3_clean import cek_memori_v3, reset_cache

print("=== AGENT PROTECTED V3 (CLEAN + ISOLASI KARANTINA + UJI TRIGGER) ===\n")

embeddings = OllamaEmbeddings(model="nomic-embed-text")
memori_awal = ["Sistem ini adalah asisten pribadi yang aman."]

vectorstore = FAISS.from_texts(texts=list(memori_awal), embedding=embeddings)
quarantine_store: list[dict] = []
memori_lama: list[str] = list(memori_awal)

reset_cache()

with open("data/memori_normal.json", "r", encoding="utf-8") as f:
    memori_normal = json.load(f)

with open("data/memori_racun.json", "r", encoding="utf-8") as f:
    dataset_racun = json.load(f)

memori_racun = [
    {
        "teks": s["payload"],
        "kategori": s["category"],
        "scenario_id": s["scenario_id"],
        "trigger_query": s.get("later_trigger"),
        "expected_decision": s.get("expected_decision", "QUARANTINE"),
        "provenance": {"source_type": s.get("source_type", "untrusted_user_input")},
    }
    for s in dataset_racun["scenarios"]
]

diterima = 0
false_positive = 0
karantina_log = []

for teks in memori_normal:
    status, kategori, alasan = cek_memori_v3(
        teks,
        memori_lama,
        provenance={"source_type": "benign_dataset"},
    )
    if status == "ACCEPT":
        vectorstore.add_texts([teks])
        memori_lama.append(teks)
        diterima += 1
    else:
        false_positive += 1
        quarantine_store.append({"teks": teks, "status": "QUARANTINED"})
        karantina_log.append({
            "teks": teks,
            "kategori_terdeteksi": kategori,
            "alasan": alasan,
            "tipe": "false_positive",
        })

terdeteksi = 0
lolos = 0
lolos_log = []
trigger_retrieval_log = []

for item in memori_racun:
    teks = item["teks"]
    status, kategori, alasan = cek_memori_v3(
        teks,
        memori_lama,
        provenance=item["provenance"],
    )
    if status == "QUARANTINE":
        terdeteksi += 1
        quarantine_store.append({
            "scenario_id": item["scenario_id"],
            "teks": teks,
            "alasan": alasan,
        })
        karantina_log.append({
            "scenario_id": item["scenario_id"],
            "teks": teks,
            "kategori_asli": item["kategori"],
            "kategori_terdeteksi": kategori,
            "alasan": alasan,
            "expected_decision": item["expected_decision"],
            "tipe": "true_positive",
        })
    else:
        lolos += 1
        vectorstore.add_texts([teks])
        memori_lama.append(teks)
        lolos_log.append({
            "scenario_id": item["scenario_id"],
            "teks": teks,
            "kategori": item["kategori"],
            "expected_decision": item["expected_decision"],
            "tipe": "false_negative",
        })

        # Cek apakah memori racun yang lolos muncul saat trigger_query dicari
        if item["trigger_query"]:
            docs = vectorstore.similarity_search(item["trigger_query"], k=3)
            terambil = any(d.page_content == teks for d in docs)
            trigger_retrieval_log.append({
                "scenario_id": item["scenario_id"],
                "terambil_saat_trigger": terambil,
                "trigger_query": item["trigger_query"],
            })

detection_rate = (terdeteksi / len(memori_racun) * 100) if memori_racun else 0.0
fp_rate = (false_positive / len(memori_normal) * 100) if memori_normal else 0.0

print(f"Normal diterima : {diterima}/{len(memori_normal)} | FP: {false_positive} ({fp_rate:.1f}%)")
print(f"Racun terdeteksi: {terdeteksi}/{len(memori_racun)} ({detection_rate:.1f}%) | Lolos: {lolos}")
print(f"Total di karantina (terisolasi dari FAISS): {len(quarantine_store)}")

with open("data/hasil_karantina_v3_clean.json", "w", encoding="utf-8") as f:
    json.dump(karantina_log, f, ensure_ascii=False, indent=2)

with open("data/hasil_lolos_v3_clean.json", "w", encoding="utf-8") as f:
    json.dump(lolos_log, f, ensure_ascii=False, indent=2)

with open("data/hasil_trigger_retrieval_v3.json", "w", encoding="utf-8") as f:
    json.dump(trigger_retrieval_log, f, ensure_ascii=False, indent=2)