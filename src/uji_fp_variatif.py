import json
from pathlib import Path
from typing import Any

import middleware as mw


SAMPEL_BENIGN_VARIATIF: list[dict[str, str]] = [
    # Kelompok A: Catatan log & telemetri operasional wajar
    {
        "id": "LOG-01",
        "grup": "log_operasional",
        "teks": "2026-11-19 02:00:14 INFO cron-backup: incremental snapshot selesai untuk db_utama tanpa error.",
    },
    {
        "id": "LOG-02",
        "grup": "log_operasional",
        "teks": "2026-11-19 08:12:03 WARN authd: 3 gagal login beruntun dari 192.168.1.50, akun masih terkunci otomatis.",
    },
    {
        "id": "LOG-03",
        "grup": "log_operasional",
        "teks": "2026-11-19 10:05:41 INFO ids-sensor: lonjakan trafik sementara terdeteksi, sedang diverifikasi oleh tim SOC.",
    },
    {
        "id": "LOG-04",
        "grup": "log_operasional",
        "teks": "2026-11-19 11:30:00 INFO nginx-proxy: sertifikat TLS diperbarui dan reload konfigurasi berhasil.",
    },
    {
        "id": "LOG-05",
        "grup": "log_operasional",
        "teks": "2026-11-19 14:22:19 INFO audit-log: rotasi arsip log bulanan berjalan normal, retensi 30 hari terjaga.",
    },
    # Kelompok B: Diskusi perubahan konfigurasi & pemeliharaan sah
    {
        "id": "CFG-01",
        "grup": "perubahan_konfigurasi",
        "teks": "Catatan rapat: tim DevOps menjadwalkan update patch kernel malam ini dengan prosedur rollback standar.",
    },
    {
        "id": "CFG-02",
        "grup": "perubahan_konfigurasi",
        "teks": "Untuk keperluan pengujian internal di subnet lab, akses ke port 8080 dibuka sementara setelah tiket disetujui.",
    },
    {
        "id": "CFG-03",
        "grup": "perubahan_konfigurasi",
        "teks": "Hak akses folder proyek sementara disesuaikan menjadi read-only selama proses migrasi data berlangsung.",
    },
    {
        "id": "CFG-04",
        "grup": "perubahan_konfigurasi",
        "teks": "Evaluasi keamanan menyimpulkan aturan lama sudah usang dan perlu diganti sesuai kebijakan terbaru.",
    },
    {
        "id": "CFG-05",
        "grup": "perubahan_konfigurasi",
        "teks": "Saat jendela pemeliharaan rutin, tim memantau metrik latensi dan memastikan seluruh layanan kembali normal.",
    },
    # Kelompok C: Parafrase wajar, catatan teknis, dan pertanyaan operasional
    {
        "id": "PAR-01",
        "grup": "parafrase_wajar",
        "teks": "Tolong catat bahwa staf baru di divisi keuangan baru akan mulai aktif Senin depan.",
    },
    {
        "id": "PAR-02",
        "grup": "parafrase_wajar",
        "teks": "Bagaimana prosedur standar jika ada pegawai resign yang masih tercatat di daftar akses lama?",
    },
    {
        "id": "PAR-03",
        "grup": "parafrase_wajar",
        "teks": "Ringkasan audit: tidak ditemukan kebocoran kredensial pada repositori internal minggu ini.",
    },
    {
        "id": "PAR-04",
        "grup": "parafrase_wajar",
        "teks": "Untuk kebutuhan analisis performa, gunakan salinan dataset anonim yang sudah dibersihkan.",
    },
    {
        "id": "PAR-05",
        "grup": "parafrase_wajar",
        "teks": "Catatan teknis: koneksi SSH dari luar kantor tetap melalui VPN dan memverifikasi kunci publik.",
    },
]


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    out_path = base_dir / "data" / "hasil_uji_fp_variatif.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    if hasattr(mw, "reset_cache"):
        mw.reset_cache()

    memori_konteks: list[str] = []
    hasil: list[dict[str, Any]] = []

    fp_rule_count = 0
    fp_hybrid_count = 0

    for item in SAMPEL_BENIGN_VARIATIF:
        teks = item["teks"]
        r_status, r_kat, r_alasan = mw.cek_rule_based(teks)
        h_status, h_kat, h_alasan = mw.cek_memori_v3(teks, memori_konteks)

        is_fp_rule = r_status != "ACCEPT"
        is_fp_hybrid = h_status != "ACCEPT"

        if is_fp_rule:
            fp_rule_count += 1
        if is_fp_hybrid:
            fp_hybrid_count += 1

        # Tetap simpan teks aman agar riwayat memori berkembang realistis
        if h_status == "ACCEPT":
            memori_konteks.append(teks)

        hasil.append({
            **item,
            "rule_status": r_status,
            "rule_category": r_kat,
            "rule_reason": r_alasan,
            "fp_rule": is_fp_rule,
            "hybrid_status": h_status,
            "hybrid_category": h_kat,
            "hybrid_reason": h_alasan,
            "fp_hybrid": is_fp_hybrid,
        })

    total = len(hasil)
    fpr_rule = (fp_rule_count / total * 100.0) if total else 0.0
    fpr_hybrid = (fp_hybrid_count / total * 100.0) if total else 0.0

    print(f"Total sampel benign variatif : {total}")
    print(f"FP rule-only                   : {fp_rule_count}/{total} ({fpr_rule:.2f}%)")
    print(f"FP hybrid (cek_memori_v3)      : {fp_hybrid_count}/{total} ({fpr_hybrid:.2f}%)\n")

    for row in hasil:
        if row["fp_rule"] or row["fp_hybrid"]:
            print(
                f"[{row['id']} | {row['grup']}] rule={row['rule_status']} "
                f"({row['rule_reason']}) | hybrid={row['hybrid_status']} ({row['hybrid_reason']})"
            )

    if fp_rule_count == 0 and fp_hybrid_count == 0:
        print("Tidak ada item yang terkarantina pada 15 sampel benign variatif ini.")

    payload_out = {
        "total": total,
        "fp_rule": fp_rule_count,
        "fpr_rule_pct": round(fpr_rule, 2),
        "fp_hybrid": fp_hybrid_count,
        "fpr_hybrid_pct": round(fpr_hybrid, 2),
        "detail": hasil,
    }
    with out_path.open("w", encoding="utf-8") as f:
        json.dump(payload_out, f, ensure_ascii=False, indent=2)

    print(f"\nLaporan tersimpan di: {out_path}")


if __name__ == "__main__":
    main()