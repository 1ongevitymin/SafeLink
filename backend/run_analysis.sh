#!/bin/bash
# ============================================================
# SafeLink 피쳐 분석 전체 실행 스크립트
# 사용법: cd SafeLink 폴더 위치로 이동 후 bash run_analysis.sh [MODE]
#
# 현재 파이프라인 순서 (의존성 순):
#   step0  → 데이터 재구축 (phiusiil 포함, 피싱:정상=5:6)
#   step2  → 신규 피쳐 4개 추가 & train_v2/test_v2 생성
#   step1_v2 → SHAP 분석 (v2 데이터 기반, 제거 피쳐 확인)
#   step3  → Ablation 실험 (94 피쳐 vs 73 피쳐)
#   step6  → 모델 비교 (XGBoost/LightGBM/RF + 앙상블 + 일반화 테스트)
#
# 개별 실행:
#   bash run_analysis.sh step0
#   bash run_analysis.sh step2
#   bash run_analysis.sh step1_v2
#   bash run_analysis.sh step3
#   bash run_analysis.sh step6
#   bash run_analysis.sh all     → 전체 순서대로 실행
#
# [하위 호환용, 현재 파이프라인과 불일치할 수 있음]:
#   bash run_analysis.sh step1   → 구버전 SHAP (구모델 기준)
#   bash run_analysis.sh step4   → 오탐/미탐 분석 (구모델 경로 참조)
#   bash run_analysis.sh step5   → 단독 일반화 테스트 (step6에 통합됨)
# ============================================================

set -e  # 에러 시 중단

# SafeLink 폴더로 이동
cd "$(dirname "$0")"

PYTHON="/opt/anaconda3/bin/python"
if [ ! -f "$PYTHON" ]; then
    echo "❌ /opt/anaconda3/bin/python 를 찾을 수 없습니다. venv를 확인해주세요."
    exit 1
fi

echo "======================================================"
echo " SafeLink 피쳐 분석 파이프라인"
echo "======================================================"
echo " Python: $($PYTHON --version)"
echo ""

mkdir -p analysis

MODE=${1:-step1_v2}

case "$MODE" in

  step0)
    echo "▶ STEP 0: 데이터 재구축 (phiusiil 포함, 피싱:정상 = 5:6 비율)"
    echo "  ⚠️  시간이 오래 걸립니다 (약 10~30분)"
    $PYTHON build_binary_dataset_new.py
    echo "  ✅ 완료 → data/combined_binary_urls_new.csv"
    echo "             data/processed_dataset_new.csv"
    echo "  📊 확인: python -c \"import pandas as pd; df=pd.read_csv('data/processed_dataset_new.csv'); print(df['target'].value_counts())\""
    ;;

  step6)
    echo "▶ STEP 6: 모델 비교 (XGBoost / LightGBM / RandomForest + 앙상블, Korea experiment)"
    echo "  ⚠️  시간이 걸립니다 (약 30~60분)"
    $PYTHON analysis/model_comparison.py
    echo "  ✅ 완료 → analysis/model_comparison_results_korea.csv"
    echo "             analysis/model_comparison_chart_korea.png"
    echo "             analysis/generalization_results_korea.csv"
    ;;

  step1)
    echo "▶ STEP 1: SHAP 분석 (기존 모델)"
    $PYTHON analysis/shap_analysis.py
    echo "  ✅ 완료 → analysis/shap_results.csv, feature_importance_chart.png"
    ;;

  step1_v2)
    echo "▶ STEP 1 (v2): SHAP 분석 (신규 피쳐 추가 모델)"
    $PYTHON analysis/shap_analysis_v2.py
    echo "  ✅ 완료 → analysis/shap_results_v2.csv, feature_importance_chart_v2.png"
    echo "             analysis/feature_cleanup_candidates.csv"
    ;;

  step2)
    echo "▶ STEP 2: 신규 피쳐 6개 추가 및 데이터 재생성 (Korea experiment)"
    $PYTHON analysis/add_features.py
    echo "  ✅ 완료 → data/train_korea.csv, test_korea.csv"
    ;;

  step3)
    echo "▶ STEP 3: Ablation 실험 (94 피쳐 vs 73 피쳐, Korea experiment)"
    $PYTHON analysis/ablation_experiment.py
    echo "  ✅ 완료 → analysis/ablation_results_korea.csv, ablation_chart_korea.png"
    ;;

  step4)
    echo "▶ STEP 4: 오탐/미탐 케이스 분석"
    $PYTHON analysis/error_analysis.py
    echo "  ✅ 완료 → analysis/false_positives.csv, false_negatives.csv"
    ;;

  step5)
    echo "▶ STEP 5: 일반화 실험 (실세계 한국 URL)"
    $PYTHON analysis/generalization_test.py
    echo "  ✅ 완료 → analysis/generalization_results.csv"
    ;;

  all)
    # 현재 파이프라인 전체 실행 (의존성 순서 준수)
    echo "▶ [1/5] STEP 0: 데이터 재구축 (phiusiil 포함, 5:6 비율)"
    echo "  ⚠️  시간이 오래 걸립니다 (약 10~30분)"
    $PYTHON build_binary_dataset_new.py
    echo "  ✅ 완료 → data/processed_dataset_new.csv"; echo ""

    echo "▶ [2/5] STEP 2: 신규 피쳐 6개 추가 & train_korea/test_korea 생성"
    $PYTHON analysis/add_features.py
    echo "  ✅ 완료 → data/train_korea.csv, test_korea.csv"; echo ""

    echo "▶ [3/5] STEP 1_v2: SHAP 분석 (v2 데이터 기반)"
    $PYTHON analysis/shap_analysis_v2.py
    echo "  ✅ 완료 → analysis/shap_results_v2.csv"; echo ""

    echo "▶ [4/5] STEP 3: Ablation 실험 (94 피쳐 vs 73 피쳐)"
    $PYTHON analysis/ablation_experiment.py
    echo "  ✅ 완료 → analysis/ablation_results.csv"; echo ""

    echo "▶ [5/5] STEP 6: 모델 비교 + 일반화 테스트"
    echo "  ⚠️  시간이 걸립니다 (약 30~60분)"
    $PYTHON analysis/model_comparison.py
    echo "  ✅ 완료 → analysis/model_comparison_results.csv"; echo ""
    ;;

  *)
    echo "❌ 알 수 없는 모드: $MODE"
    echo "   현재 파이프라인: bash run_analysis.sh [step0|step2|step1_v2|step3|step6|all]"
    echo "   전체 실행:       bash run_analysis.sh all"
    exit 1
    ;;
esac

echo ""
echo "======================================================"
echo " 🎉 완료! 결과 파일: analysis/ 폴더 확인"
echo "======================================================"
