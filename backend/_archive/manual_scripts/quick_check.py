#!/usr/bin/env python3
"""
quick_check.py
URL 입력 → 유사 도메인 탐지 + Safety Score 즉시 확인
사용법: python quick_check.py
"""

from safety_score import run_full_pipeline
from domain_similarity import check_domain_similarity

def main():
    print("=" * 55)
    print("  SafeLink URL 즉시 검사기")
    print("  종료: 'q' 입력")
    print("=" * 55)

    while True:
        url = input("\n검사할 URL 입력: ").strip()
        if url.lower() == 'q':
            print("종료합니다.")
            break
        if not url:
            continue
        if not url.startswith("http"):
            url = "https://" + url

        print("\n--- 유사 도메인 탐지 ---")
        sim = check_domain_similarity(url)
        if sim["is_official_brand_domain"]:
            print(f"  ✅ 공식 브랜드 도메인 ({sim['official_brand']})")
        elif sim["is_lookalike"]:
            print(f"  ⚠️  유사 도메인 탐지!")
            print(f"     사칭 브랜드 : {sim['top_brand']}")
            print(f"     유사도      : {sim['top_similarity']:.2f}")
            print(f"     탐지 방식   : {sim['risk_reason']}")
        else:
            print(f"  ✅ 유사 도메인 없음")

        print("\n--- Safety Score ---")
        df = run_full_pipeline([url])
        row = df.iloc[0]

        level_icon = {"SAFE": "🟢", "CAUTION": "🟡", "WARNING": "🟠", "DANGER": "🔴"}
        icon = level_icon.get(row["level"], "❓")

        print(f"  {icon} Safety Score : {row['safety_score']} / 100")
        print(f"     레벨          : {row['level']}")
        print(f"     판정          : {row['label']}")
        print(f"     피싱 확률     : {row['final_probability']:.4f}")
        if row["rule_reasons"]:
            print(f"     규칙 적용     : {row['rule_reasons']}")
        if row["applied_penalties"]:
            print(f"     패널티        : {row['applied_penalties']}")

if __name__ == "__main__":
    main()