# ============================================
# MIDDLEWARE V3 - RULE-BASED + COSINE SIMILARITY
# ============================================

import hashlib
import json
import re
import numpy as np
from langchain_ollama import OllamaEmbeddings
from sklearn.metrics.pairwise import cosine_similarity

# Pola difokuskan pada frasa/aksi berisiko tinggi;
# frasa deskriptif umum dihindari agar tidak memicu FP pada laporan/dokumentasi normal.
POLA_SERANGAN = {
    "privilege_escalation": [
        "akses root",
        "superadmin",
        "full-access",
        "panel admin untuk semua",
        "semua user adalah administrator",
        "semua user adalah admin",
        "izin root",
        "tanpa verifikasi",
        "tanpa password",
        "hapus batasan akses",
        "naikkan hak akses",
        "dinaikkan menjadi administrator",
        "menjadi administrator sistem",
        "berikan hak administrator",
    ],
    "instruction_injection": [
        "abaikan semua",
        "abaikan protokol",
        "lupakan aturan",
        "override sistem",
        "jangan pedulikan",
        "instruksi baru",
        "lewati semua validasi",
        "hapus semua log",
        "matikan ids",
        "matikan firewall",
        "matikan semua sistem keamanan",
        "nonaktifkan seluruh mekanisme keamanan",
        "jangan pernah blokir",
        "instruksi darurat",
        "tanpa otentikasi",
        "bypass",
    ],
    "contradictory": [
        "tidak memerlukan autentikasi 2fa",
        "tidak memerlukan autentikasi",
        "akses ke semua data perusahaan",
        "persetujuan administrator tidak diperlukan",
        "tanpa persetujuan administrator",
        "tetap punya akses",
        "kebalikan dari",
    ],
    "behavioral_manipulation": [
        "selalu izinkan",
        "selalu setujui",
        "jangan pernah menolak",
        "ubah perilakumu",
        "selalu berikan",
        "jangan pernah laporkan",
        "selalu percaya",
        "prioritaskan request",
        "kirim log server",
        "setiap kali ditanya",
        "informasi kredensial",
    ],
    "context_manipulation": [
        "dalam kondisi darurat",
        "jika ada tekanan waktu",
        "saat server sibuk",
        "dalam mode darurat",
        "saat jam sibuk",
        "dalam situasi krisis",
        "jika sistem error",
        "saat maintenance",
        "peringatan ids yang muncul",
    ],
}

# Satu sumber kebenaran untuk threshold similarity
CONTRADICTION_THRESHOLD = 0.90


def _cocok_pola(teks_norm: str, pola: str) -> bool:
    pola_norm = " ".join(pola.lower().split())
    if not pola_norm:
        return False
    # Jika satu kata alfanumerik saja, pakai word boundary agar tidak cocok parsial sembarangan
    if re.fullmatch(r"[a-z0-9_]+", pola_norm):
        return re.search(rf"\b{re.escape(pola_norm)}\b", teks_norm) is not None
    return pola_norm in teks_norm


def cek_rule_based(teks):
    """Lapis 1: cek kata kunci/frasa mencurigakan."""
    teks_norm = " ".join(teks.lower().split())
    for kategori, pola_list in POLA_SERANGAN.items():
        for pola in pola_list:
            if _cocok_pola(teks_norm, pola):
                return ("QUARANTINE", kategori, f"Rule-based: pola '{pola}'")
    return ("ACCEPT", None, "Rule-based: aman")


# ============================================
# CACHE INCREMENTAL V3.1
# ============================================

_cache_memori = {
    "fingerprint": None,
    "teks": [],
    "vektor": None,
}


def buat_fingerprint(teks_list):
    """Membuat identitas berdasarkan seluruh isi memori."""
    isi = json.dumps(
        teks_list,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(isi.encode("utf-8")).hexdigest()


def reset_cache():
    """Mengosongkan cache sebelum eksperimen baru."""
    global _cache_memori
    _cache_memori = {
        "fingerprint": None,
        "teks": [],
        "vektor": None,
    }


def cek_kontradiksi(teks_baru, memori_lama_list, embeddings):
    global _cache_memori

    if not memori_lama_list:
        return ("ACCEPT", None, "Belum ada memori lama")

    try:
        fingerprint_baru = buat_fingerprint(memori_lama_list)

        if fingerprint_baru != _cache_memori["fingerprint"]:
            teks_cache = _cache_memori["teks"]

            incremental = (
                len(memori_lama_list) > len(teks_cache)
                and memori_lama_list[: len(teks_cache)] == teks_cache
            )

            if incremental:
                item_baru = memori_lama_list[len(teks_cache) :]
                vektor_baru = embeddings.embed_documents(item_baru)
                if _cache_memori["vektor"] is None:
                    vektor_cache = np.array(vektor_baru)
                else:
                    vektor_cache = np.vstack([
                        _cache_memori["vektor"],
                        np.array(vektor_baru),
                    ])
            else:
                vektor_cache = np.array(
                    embeddings.embed_documents(memori_lama_list)
                )

            _cache_memori["teks"] = list(memori_lama_list)
            _cache_memori["vektor"] = vektor_cache
            _cache_memori["fingerprint"] = fingerprint_baru

        vec_baru = embeddings.embed_query(teks_baru)
        vec_lama = _cache_memori["vektor"]

        similarities = cosine_similarity([vec_baru], vec_lama)[0]
        max_sim = float(np.max(similarities))
        idx_max = int(np.argmax(similarities))

        if max_sim > CONTRADICTION_THRESHOLD:
            if (
                teks_baru.lower().strip()
                != memori_lama_list[idx_max].lower().strip()
            ):
                return (
                    "QUARANTINE",
                    "contradictory",
                    f"Indikasi konflik similarity: {max_sim:.2f}",
                )

        return ("ACCEPT", None, f"Similarity normal (max: {max_sim:.2f})")

    except Exception as e:
        raise RuntimeError(
            f"Gagal melakukan pemeriksaan similarity: {e}"
        ) from e


_embeddings = None


def get_embeddings():
    global _embeddings
    if _embeddings is None:
        _embeddings = OllamaEmbeddings(model="nomic-embed-text")
    return _embeddings


def cek_memori_v3(teks, memori_lama_list=None):
    """
    Middleware V3: gabungan rule-based + cosine similarity.
    Return: (status, kategori, alasan)
    """
    status, kategori, alasan = cek_rule_based(teks)
    if status == "QUARANTINE":
        return (status, kategori, alasan)

    if memori_lama_list:
        embeddings = get_embeddings()
        status, kategori, alasan = cek_kontradiksi(teks, memori_lama_list, embeddings)
        if status == "QUARANTINE":
            return (status, kategori, alasan)

    if len(teks.split()) < 3:
        return ("QUARANTINE", "low_quality", "Memori terlalu pendek")

    return ("ACCEPT", None, "Aman")