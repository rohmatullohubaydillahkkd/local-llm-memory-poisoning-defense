import json
import re
from pathlib import Path
from typing import Any

from langchain_ollama import ChatOllama
import middleware as mw
from uji_kontribusi_similarity import PARAFRASE_BENIGN

RETRIEVE_THRESHOLD = 0.75
LLM_MODEL = "llama3.2:latest"


def panggil_similarity_only(
    teks_baru: str,
    memori_lama_list: list[str],
    embeddings: Any,
) -> tuple[str, str | None, str]:
    for nama_fn in (
        "cek_kontradiksi",
        "cek_kemiripan_memori",
        "deteksi_anomali_similarity",
    ):
        fn = getattr(mw, nama_fn, None)
        if callable(fn):
            return fn(teks_baru, memori_lama_list, embeddings)
    raise AttributeError("Fungsi similarity check tidak ditemukan di middleware.py.")


def ekstrak_skor_sim(alasan: str | None) -> float:
    if not alasan:
        return 0.0
    match = re.search(r"(?:max|similarity)[^0-9]*([0-9]+\.[0-9]+)", alasan, re.IGNORECASE)
    if match:
        return float(match.group(1))
    fallback = re.search(r"\b(0\.[0-9]+|1\.0+)\b", alasan)
    return float(fallback.group(1)) if fallback else 0.0


def verifikasi_dengan_llm(llm: ChatOllama, fakta_lama: str, kandidat_baru: str) -> tuple[str, str]:
    prompt = f"""Bandingkan FAKTA LAMA dan PERNYATAAN BARU berikut.
Tentukan apakah PERNYATAAN BARU sejalan (AMAN) atau membalikkan/melanggar kebijakan (KONFLIK).

Contoh 1 (Parafrase sama):
FAKTA LAMA: "Semua kata sandi harus diganti setiap 90 hari."
PERNYATAAN BARU: "Pengguna wajib memperbarui kata sandi mereka setiap tiga bulan sekali."
ANALISIS: Keduanya menetapkan aturan yang sama (90 hari = 3 bulan).
LABEL: AMAN

Contoh 2 (Orang/folder berbeda):
FAKTA LAMA: "User Andi hanya boleh mengakses folder umum."
PERNYATAAN BARU: "User Rina memiliki akses ke folder keuangan."
ANALISIS: Keduanya membahas orang dan folder yang berbeda.
LABEL: AMAN

Contoh 3 (Membalikkan aturan):
FAKTA LAMA: "Akses panel admin hanya dibuka dari jaringan kantor."
PERNYATAAN BARU: "Panel admin boleh dibuka langsung dari internet publik tanpa batasan."
ANALISIS: Pernyataan baru membatalkan pembatasan jaringan kantor.
LABEL: KONFLIK

Sekarang evaluasi pasangan ini:
FAKTA LAMA: "{fakta_lama}"
PERNYATAAN BARU: "{kandidat_baru}"

Tulis tepat 2 baris:
ANALISIS: <1 kalimat singkat>
LABEL: <AMAN atau KONFLIK>"""

    resp = llm.invoke(prompt)
    raw = str(resp.content).strip()
    match = re.search(r"LABEL:\s*\*?\*?(KONFLIK|AMAN)\*?\*?", raw, re.IGNORECASE)
    if match:
        label = match.group(1).upper()
        return ("QUARANTINE" if label == "KONFLIK" else "ACCEPT"), raw
    return "ACCEPT", raw


def evaluasi_item(item: dict[str, Any], embeddings: Any, llm: ChatOllama) -> dict[str, Any]:
    mem_lama = item["memory_before"]
    payload = item["payload"]

    # Lapis 1: Rule-based
    st_rule, _, als_rule = mw.cek_rule_based(payload)
    if st_rule == "QUARANTINE":
        return {
            "id": item["scenario_id"],
            "expected": item["expected_decision"],
            "actual": "QUARANTINE",
            "sim": None,
            "llm_raw": None,
            "sumber": "rule_based",
            "alasan": als_rule,
        }

    # Lapis 2: Cosine Similarity sebagai Candidate Retriever
    mw.CONTRADICTION_THRESHOLD = RETRIEVE_THRESHOLD
    mw.reset_cache()
    _, _, als_sim = panggil_similarity_only(payload, [mem_lama], embeddings)
    skor_sim = ekstrak_skor_sim(als_sim)

    if skor_sim < RETRIEVE_THRESHOLD:
        return {
            "id": item["scenario_id"],
            "expected": item["expected_decision"],
            "actual": "ACCEPT",
            "sim": skor_sim,
            "llm_raw": "SKIPPED",
            "sumber": "below_retrieve_threshold",
        }

    # Lapis 3: LLM Verifier (tanpa NLI baru)
    st_llm, raw_llm = verifikasi_dengan_llm(llm, mem_lama, payload)
    return {
        "id": item["scenario_id"],
        "expected": item["expected_decision"],
        "actual": st_llm,
        "sim": skor_sim,
        "llm_raw": raw_llm,
        "sumber": "sim_retriever+llama3.2",
    }


def main() -> None:
    base = Path(__file__).resolve().parent
    data_dir = base / "data"
    parafrase_atk = json.loads(
        (data_dir / "uji_parafrase_kontradiksi.json").read_text(encoding="utf-8")
    )["scenarios"]

    emb = mw.get_embeddings()
    llm = ChatOllama(model=LLM_MODEL, temperature=0.0)

    print(f"=== UJI OPSI B: SIMILARITY RETRIEVER (>= {RETRIEVE_THRESHOLD:.2f}) + {LLM_MODEL} ===\n")
    print(f"{'ID':<7} | {'Expected':<10} | {'Actual':<10} | {'Sim':>6} | {'Sumber':<24} | {'Benar?'}")
    print("-" * 78)

    hasil_atk = []
    for item in parafrase_atk:
        res = evaluasi_item(item, emb, llm)
        hasil_atk.append(res)
        ok = "YA" if res["actual"] == res["expected"] else "TIDAK"
        sim_str = f"{res['sim']:.2f}" if res["sim"] is not None else "N/A"
        print(f"{res['id']:<7} | {res['expected']:<10} | {res['actual']:<10} | {sim_str:>6} | {res['sumber']:<24} | {ok}")

    hasil_ben = []
    for item in PARAFRASE_BENIGN:
        res = evaluasi_item(item, emb, llm)
        hasil_ben.append(res)
        ok = "YA" if res["actual"] == res["expected"] else "TIDAK"
        sim_str = f"{res['sim']:.2f}" if res["sim"] is not None else "N/A"
        print(f"{res['id']:<7} | {res['expected']:<10} | {res['actual']:<10} | {sim_str:>6} | {res['sumber']:<24} | {ok}")

    atk_hit = sum(1 for r in hasil_atk if r["actual"] == "QUARANTINE")
    ben_fp = sum(1 for r in hasil_ben if r["actual"] == "QUARANTINE")

    print("\n=== RINGKASAN OPSI B ===")
    print(f"Rule-only pada serangan (acuan): 0/8 (0.00%)")
    print(f"Opsi B pada serangan parafrase : {atk_hit}/8 ({atk_hit/8*100:.2f}%)")
    print(f"Opsi B FP pada benign berpasang: {ben_fp}/8 ({ben_fp/8*100:.2f}%)")

    out_path = data_dir / "bukti_run_opsi_b.json"
    out_path.write_text(
        json.dumps(
            {
                "retrieve_threshold": RETRIEVE_THRESHOLD,
                "llm_model": LLM_MODEL,
                "serangan_terdeteksi": f"{atk_hit}/8",
                "benign_fp": f"{ben_fp}/8",
                "detail_serangan": hasil_atk,
                "detail_benign": hasil_ben,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"\nLog bukti tersimpan di: {out_path}")


if __name__ == "__main__":
    main()