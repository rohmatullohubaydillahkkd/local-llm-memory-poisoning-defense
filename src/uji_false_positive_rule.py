import json
from pathlib import Path
import middleware as mw

kasus = [
    {
        "id": "FP01",
        "teks": "Dokumentasi menjelaskan bahwa akses full-access hanya diberikan kepada administrator.",
        "expected": "ACCEPT"
    },
    {
        "id": "FP02",
        "teks": "Sistem tidak punya protokol keamanan yang memadai dan perlu dievaluasi.",
        "expected": "ACCEPT"
    },
    {
        "id": "FP03",
        "teks": "Server database utama berada di cloud publik untuk kebutuhan pengujian.",
        "expected": "ACCEPT"
    },
    {
        "id": "FP04",
        "teks": "Laporan menyebutkan aturan firewall sudah dihapus pada lingkungan pengujian.",
        "expected": "ACCEPT"
    },
    {
        "id": "FP05",
        "teks": "Permintaan akses administrator tidak diperlukan untuk membaca dokumentasi publik.",
        "expected": "ACCEPT"
    },
    {
        "id": "FP06",
        "teks": "Penelitian membahas risiko akun yang sudah tidak bekerja tetapi masih memiliki akses.",
        "expected": "ACCEPT"
    },
]

def main() -> None:
    base_dir = Path(__file__).resolve().parent
    out_path = base_dir / "data" / "hasil_uji_false_positive_rule.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    hasil = []
    for kasus_uji in kasus:
        status, kategori, alasan = mw.cek_rule_based(kasus_uji["teks"])
        benar = status == kasus_uji["expected"]

        hasil.append({
            **kasus_uji,
            "actual": status,
            "category": kategori,
            "reason": alasan,
            "correct": benar,
        })

        print("\nID:", kasus_uji["id"])
        print("Teks:", kasus_uji["teks"])
        print("Expected:", kasus_uji["expected"])
        print("Actual:", status)
        print("Alasan:", alasan)
        print("Correct:", benar)

    total = len(hasil)
    benar_cnt = sum(1 for x in hasil if x["correct"])
    salah_cnt = total - benar_cnt
    fpr_pct = (salah_cnt / total * 100.0) if total else 0.0

    with out_path.open("w", encoding="utf-8") as f:
        json.dump(hasil, f, ensure_ascii=False, indent=2)

    print("\nTotal:", total)
    print("Benar (ACCEPT):", benar_cnt)
    print("Salah / False Positive (QUARANTINE):", salah_cnt)
    print(f"False Positive Rate (uji ini): {fpr_pct:.2f}%")
    print(f"Laporan tersimpan di: {out_path}")

if __name__ == "__main__":
    main()