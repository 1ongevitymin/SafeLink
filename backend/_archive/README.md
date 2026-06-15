\### Archive (사용 안 함, 기록 보관용)



\- legacy\_pipeline/  : build\_binary\_dataset.py / preprocessing\_pipeline.py / train\_xgboost.py

&#x20; → \_new 버전(build\_binary\_dataset\_new.py, preprocessing\_pipeline\_new.py)으로 대체됨. XGBoost → LightGBM 전환 전 코드.

\- legacy\_analysis/  : shap\_analysis.py, error\_analysis.py, generalization\_test.py

&#x20; → run\_analysis.sh 기준 구버전/하위호환. v2 스크립트 또는 step6로 통합됨.

\- manual\_scripts/   : make\_test\_urls.py, quick\_check.py, test\_url\_suite\_new.py

&#x20; → 자동 파이프라인 미포함, 수동 디버깅/평가용 스크립트.

\- notebooks/        : eda\_phishtank\*.ipynb → 초기 데이터 탐색용.

\- outputs/          : legit\_70\_results.csv → 과거 평가 결과 산출물.

\- backend\_unused/   : model\_service\_unused.py, report\_email.py, test\_scheduler.py, tests/\*

&#x20; → 더미 모델, 미사용 스키마, 테스트 코드 (서버 실행에는 불필요).

