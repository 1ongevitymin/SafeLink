import subprocess
import sys

def run(cmd):
    print(f"\n=== {' '.join(cmd)} ===")
    subprocess.run(cmd, check=True)

commands = [
    [sys.executable, "-m", "pip", "install", "--upgrade", "pip"],
    [sys.executable, "-m", "pip", "install", "-r", "requirements.txt"],
    [sys.executable, "make_lists.py"],
    [sys.executable, "build_binary_dataset_new.py",
        "--data-dir", "data/sources",
        "--combined-csv", "data/combined_binary_urls_new.csv",
        "--curated-legit-csv", "data/legit_curated_urls.csv",
        "--split-mode", "group",
        "--split-search-trials", "220",
        "--hard-negative-per-group", "240",
        "--hard-positive-per-group", "220",
        "--log-level", "INFO"],
    [sys.executable, "analysis/add_features.py"],
    [sys.executable, "train_lgbm.py"],
]

for cmd in commands:
    try:
        run(cmd)
    except subprocess.CalledProcessError:
        print(f"\n[ERROR] 실패: {' '.join(cmd)}")
        sys.exit(1)

print("\n=== 완료 ===")