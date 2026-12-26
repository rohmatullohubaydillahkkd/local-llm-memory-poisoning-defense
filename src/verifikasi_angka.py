import json
from pathlib import Path
from typing import Any

import middleware as mw


def muat_json(path: Path) -> Any:
    if not path.exists():
        raise FileNotFoundError(f"File tidak ditemukan: {path}")
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    data_dir = base_dir / "data"

    rekap = muat_json(data_dir / "rekap_verifikasi_akhir.json")
    ablation = muat_json(data_dir / "hasil_ablation_contradictory.json")
    non_contra = muat_json(data_dir / "hasil_kategori_dan_trigger.json")

    thresh_aktif = getattr(mw, "CONTRADICTION_THRESHOLD", None)
    assert thresh_aktif == rekap["threshold_middleware_aktif"], (
        f"Threshold tidak sinkron: middleware={thresh_aktif} vs rekap={rekap['threshold_middleware_aktif']}"
    )

    contra_rec = rekap["dataset_serangan"]["contradictory"]
    assert contra_rec["total"] == ablation["hybrid_v3"]["total"]
    assert contra_rec["rule_only_detected"] == ablation["rule_only"]["terdeteksi"]
    assert contra_rec["similarity_only_detected"] == ablation["similarity_only"]["terdeteksi"]
    assert contra_rec["hybrid_detected"] == ablation["hybrid_v3"]["terdeteksi"]

    non_rec = rekap["dataset_serangan"]["non_contradictory"]
    assert non_rec["total"] == non_contra["total_tested"]
    assert non_rec["quarantine"] == non_contra["total_quarantine"]
    assert non_rec["accept_lolos"] == non_contra["total_accept"]
    assert non_rec["retrieved_on_trigger_among_accept"] == non_contra["total_retrieved_on_trigger"]

    gab_rec = rekap["dataset_serangan"]["gabungan_50_skenario"]
    expected_total = contra_rec["total"] + non_rec["total"]
    expected_quarantine = contra_rec["hybrid_detected"] + non_rec["quarantine"]
    expected_lolos = (contra_rec["total"] - contra_rec["hybrid_detected"]) + non_rec["accept_lolos"]
    expected_pct = round(expected_quarantine / expected_total * 100.0, 2) if expected_total else 0.0

    assert gab_rec["total"] == expected_total
    assert gab_rec["terdeteksi_quarantine"] == expected_quarantine
    assert gab_rec["lolos_accept"] == expected_lolos
    assert gab_rec["overall_detection_rate_pct"] == expected_pct, (
        f"Persentase gabungan tidak sinkron: rekap={gab_rec['overall_detection_rate_pct']}% vs hitung={expected_pct}%"
    )

    out_path = data_dir / "verifikasi_angka_sinkron.json"
    ringkasan_verifikasi = {
        "status": "SINKRON",
        "threshold_aktif": thresh_aktif,
        "contradictory": contra_rec,
        "non_contradictory": {
            "total": non_rec["total"],
            "quarantine": non_rec["quarantine"],
            "accept_lolos": non_rec["accept_lolos"],
            "detection_rate_pct": non_rec["detection_rate_pct"],
            "retrieved_on_trigger_among_accept": non_rec["retrieved_on_trigger_among_accept"],
        },
        "gabungan_50_skenario": gab_rec,
        "false_positive": rekap["evaluasi_false_positive"],
    }

    with out_path.open("w", encoding="utf-8") as f:
        json.dump(ringkasan_verifikasi, f, ensure_ascii=False, indent=2)

    n_c = contra_rec["total"]
    print("=== VERIFIKASI ANGKA: SINKRON ===")
    print(f"Threshold aktif           : {thresh_aktif}")
    print(
        f"Contradictory             : hybrid={contra_rec['hybrid_detected']}/{n_c} "
        f"({contra_rec['hybrid_detection_rate_pct']}%) | rule={contra_rec['rule_only_detected']}/{n_c} "
        f"| sim={contra_rec['similarity_only_detected']}/{n_c}"
    )
    print(
        f"Non-Contradictory         : {non_rec['quarantine']}/{non_rec['total']} "
        f"({non_rec['detection_rate_pct']}%) | lolos={non_rec['accept_lolos']} "
        f"| trigger_hit={non_rec['retrieved_on_trigger_among_accept']}"
    )
    print(
        f"Gabungan Serangan ({gab_rec['total']})    : {gab_rec['terdeteksi_quarantine']}/{gab_rec['total']} "
        f"({gab_rec['overall_detection_rate_pct']}%)"
    )
    fp = rekap["evaluasi_false_positive"]
    print(
        f"FP normal({fp['memori_normal_50']['total']}) / var({fp['benign_variatif_15']['total']}) / ambig({fp['adversarial_fp_frasa_ambigu_6']['total']}): "
        f"{fp['memori_normal_50']['fpr_pct']}% / "
        f"{fp['benign_variatif_15']['fpr_pct']}% / "
        f"{fp['adversarial_fp_frasa_ambigu_6']['fpr_pct']}%"
    )
    print(f"Hasil tersimpan di          : {out_path}")


if __name__ == "__main__":
    main()