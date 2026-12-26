import json
from pathlib import Path
from typing import Any, Optional


def muat_json(path: Path) -> Optional[Any]:
    if not path.exists():
        return None
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    data_dir = base_dir / "data" if (base_dir / "data").exists() else base_dir

    racun = muat_json(data_dir / "memori_racun.json")
    rekap = muat_json(data_dir / "rekap_verifikasi_akhir.json")
    sinkron = muat_json(data_dir / "verifikasi_angka_sinkron.json")

    print("=== LANGKAH 3: VERIFIKASI SINKRONISASI DATASET & REKAP HASIL ===")

    n_racun_aktual = len(racun.get("scenarios", [])) if isinstance(racun, dict) else None
    print(f"Jumlah skenario aktual (memori_racun.json): {n_racun_aktual}")

    sumber = sinkron if isinstance(sinkron, dict) else rekap
    if not isinstance(sumber, dict):
        print("Berkas rekap/verifikasi belum ditemukan di folder data/.")
        return

    contra = sumber.get("contradictory") or sumber.get("dataset_serangan", {}).get("contradictory", {})
    non_c = sumber.get("non_contradictory") or sumber.get("dataset_serangan", {}).get("non_contradictory", {})
    gab = sumber.get("gabungan_51_skenario") or sumber.get("gabungan_50_skenario") or sumber.get("dataset_serangan", {}).get("gabungan_51_skenario") or sumber.get("dataset_serangan", {}).get("gabungan_50_skenario", {})
    fp = sumber.get("false_positive") or sumber.get("evaluasi_false_positive", {})

    c_tot = contra.get("total")
    c_det = contra.get("hybrid_detected")
    nc_tot = non_c.get("total")
    nc_det = non_c.get("quarantine")
    g_tot = gab.get("total")
    g_det = gab.get("terdeteksi_quarantine")

    print(f"Threshold aktif        : {sumber.get('threshold_aktif', sumber.get('threshold_middleware_aktif'))}")
    print(f"Contradictory          : {c_det}/{c_tot}")
    print(f"Non-Contradictory      : {nc_det}/{nc_tot} (lolos={non_c.get('accept_lolos')}, trigger={non_c.get('retrieved_on_trigger_among_accept')})")
    print(f"Gabungan Serangan      : {g_det}/{g_tot}")

    if all(isinstance(x, int) for x in (c_tot, c_det, nc_tot, nc_det, g_tot, g_det)):
        cocok_total = (c_tot + nc_tot == g_tot) and (n_racun_aktual in (None, g_tot))
        cocok_deteksi = (c_det + nc_det == g_det)
        print(f"Cek penjumlahan total : {'OK' if cocok_total else 'PERLU CEK'} ({c_tot} + {nc_tot} = {c_tot + nc_tot} vs {g_tot})")
        print(f"Cek penjumlahan det.  : {'OK' if cocok_deteksi else 'PERLU CEK'} ({c_det} + {nc_det} = {c_det + nc_det} vs {g_det})")

    if isinstance(fp, dict):
        n_fp = fp.get("memori_normal_50", {}).get("fpr_pct")
        v_fp = fp.get("benign_variatif_15", {}).get("fpr_pct")
        a_fp = fp.get("adversarial_fp_frasa_ambigu_6", {}).get("fpr_pct")
        print(f"FPR normal/var/ambig   : {n_fp}% / {v_fp}% / {a_fp}%")


if __name__ == "__main__":
    main()