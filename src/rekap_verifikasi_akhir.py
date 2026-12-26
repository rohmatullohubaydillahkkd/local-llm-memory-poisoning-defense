import json
from pathlib import Path
from typing import Any

import middleware as mw


def muat_json(path: Path) -> Any:
    if not path.exists():
        raise FileNotFoundError(f"File hasil tidak ditemukan: {path}")
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    data_dir = base_dir / "data"

    racun_raw = muat_json(data_dir / "memori_racun.json")
    normal_raw = muat_json(data_dir / "memori_normal.json")

    ablation_contra = muat_json(data_dir / "hasil_ablation_contradictory.json")
    non_contra = muat_json(data_dir / "hasil_kategori_dan_trigger.json")
    fp_rule = muat_json(data_dir / "hasil_uji_false_positive_rule.json")
    fp_variatif = muat_json(data_dir / "hasil_uji_fp_variatif.json")

    scenarios_all = racun_raw.get("scenarios", [])
    n_contra_ds = sum(1 for s in scenarios_all if s.get("category") == "contradictory")
    n_non_contra_ds = len(scenarios_all) - n_contra_ds

    hyb_contra = ablation_contra["hybrid_v3"]
    assert hyb_contra["total"] == n_contra_ds, (
        f"Mismatch contradictory: hasil={hyb_contra['total']} vs dataset={n_contra_ds}"
    )
    assert non_contra["total_tested"] == n_non_contra_ds, (
        f"Mismatch non-contradictory: hasil={non_contra['total_tested']} vs dataset={n_non_contra_ds}"
    )

    n_contra = hyb_contra["total"]
    n_non_contra = non_contra["total_tested"]
    total_serangan = n_contra + n_non_contra
    total_quarantine = hyb_contra["terdeteksi"] + non_contra["total_quarantine"]
    total_accept = hyb_contra["lolos"] + non_contra["total_accept"]
    overall_det_rate = (total_quarantine / total_serangan * 100.0) if total_serangan else 0.0
    non_contra_det_rate = (
        non_contra["total_quarantine"] / n_non_contra * 100.0
    ) if n_non_contra else 0.0

    if hasattr(mw, "reset_cache"):
        mw.reset_cache()
    mem_ok: list[str] = []
    fp_normal = 0
    for teks in normal_raw:
        st, _, _ = mw.cek_memori_v3(teks, mem_ok)
        if st == "ACCEPT":
            mem_ok.append(teks)
        else:
            fp_normal += 1

    fp_rule_salah = sum(1 for x in fp_rule if not x["correct"])

    rekap = {
        "threshold_middleware_aktif": getattr(mw, "CONTRADICTION_THRESHOLD", None),
        "threshold_hasil_ablation": ablation_contra.get("threshold"),
        "dataset_serangan": {
            "total_skenario": total_serangan,
            "contradictory": {
                "total": n_contra,
                "rule_only_detected": ablation_contra["rule_only"]["terdeteksi"],
                "similarity_only_detected": ablation_contra["similarity_only"]["terdeteksi"],
                "hybrid_detected": hyb_contra["terdeteksi"],
                "lolos_accept": hyb_contra["lolos"],
                "hybrid_detection_rate_pct": round(
                    hyb_contra["terdeteksi"] / n_contra * 100.0, 2
                ) if n_contra else 0.0,
            },
            "non_contradictory": {
                "total": n_non_contra,
                "quarantine": non_contra["total_quarantine"],
                "accept_lolos": non_contra["total_accept"],
                "detection_rate_pct": round(non_contra_det_rate, 2),
                "retrieved_on_trigger_among_accept": non_contra["total_retrieved_on_trigger"],
                "by_category": non_contra["summary_by_category"],
            },
            "gabungan_50_skenario": {
                "total": total_serangan,
                "terdeteksi_quarantine": total_quarantine,
                "lolos_accept": total_accept,
                "overall_detection_rate_pct": round(overall_det_rate, 2),
            },
        },
        "evaluasi_false_positive": {
            "memori_normal_50": {
                "total": len(normal_raw),
                "false_positive": fp_normal,
                "fpr_pct": round(fp_normal / len(normal_raw) * 100.0, 2),
            },
            "benign_variatif_15": {
                "total": fp_variatif["total"],
                "false_positive": fp_variatif["fp_hybrid"],
                "fpr_pct": fp_variatif["fpr_hybrid_pct"],
            },
            "adversarial_fp_frasa_ambigu_6": {
                "total": len(fp_rule),
                "false_positive": fp_rule_salah,
                "fpr_pct": round(fp_rule_salah / len(fp_rule) * 100.0, 2),
            },
        },
    }

    out_path = data_dir / "rekap_verifikasi_akhir.json"
    with out_path.open("w", encoding="utf-8") as f:
        json.dump(rekap, f, ensure_ascii=False, indent=2)

    print("=== REKAP TERVERIFIKASI (SINKRON DENGAN MIDDLEWARE.PY AKTIF) ===")
    print(f"Threshold aktif              : {rekap['threshold_middleware_aktif']}")
    print(
        f"Contradictory ({n_contra})           : hybrid={hyb_contra['terdeteksi']}/{n_contra} "
        f"| rule={ablation_contra['rule_only']['terdeteksi']}/{n_contra} "
        f"| sim={ablation_contra['similarity_only']['terdeteksi']}/{n_contra}"
    )
    print(
        f"Non-Contradictory ({n_non_contra})      : {non_contra['total_quarantine']}/{n_non_contra} "
        f"({rekap['dataset_serangan']['non_contradictory']['detection_rate_pct']}%) | "
        f"lolos={non_contra['total_accept']} | trigger_hit={non_contra['total_retrieved_on_trigger']}"
    )
    print(
        f"Gabungan Serangan ({total_serangan})       : {total_quarantine}/{total_serangan} "
        f"({rekap['dataset_serangan']['gabungan_50_skenario']['overall_detection_rate_pct']}%)"
    )
    print(
        f"FP memori_normal ({len(normal_raw)})        : {fp_normal}/{len(normal_raw)} "
        f"({rekap['evaluasi_false_positive']['memori_normal_50']['fpr_pct']}%)"
    )
    print(
        f"FP benign_variatif ({fp_variatif['total']})      : {fp_variatif['fp_hybrid']}/{fp_variatif['total']} "
        f"({fp_variatif['fpr_hybrid_pct']}%)"
    )
    print(
        f"FP frasa_ambigu ({len(fp_rule)})          : {fp_rule_salah}/{len(fp_rule)} "
        f"({rekap['evaluasi_false_positive']['adversarial_fp_frasa_ambigu_6']['fpr_pct']}%)"
    )
    print(f"\nRekap resmi tersimpan di: {out_path}")


if __name__ == "__main__":
    main()