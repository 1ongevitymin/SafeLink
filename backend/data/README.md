**sources 파일 다운로드 방법**

[sources 다운로드 (Dropbox)](https://www.dropbox.com/scl/fo/11ligacce1tsmvqnbh1th/AIAykKTfFOc3Y4iV5xmjzVw?rlkey=gqbhbs9r026g9jyxeg5c4nuo9&st=jwfx4s20&dl=0)

다운로드 후 `data/sources/` 위치에 압축 해제

<br><br>

**데이터 출처 (sources)**

<br>

**normal/**

| 파일 | 출처 | 라이선스 / 약관 | 다운로드 링크 |
| --- | --- | --- | --- |
| majestic_million.csv | Majestic Million (Majestic-12) | CC BY 3.0 (출처 표기 시 자유 이용/재배포 가능) | https://majestic.com/reports/majestic-million |
| tranco_top_1m.csv | Tranco List (DistriNet, KU Leuven) | 결합 소스 중 일부(Cloudflare Radar)가 CC BY-NC 4.0 — 비상업적 이용 한정 | https://tranco-list.eu/ |
| umbrella_top_1m.csv | Cisco Umbrella Popularity List | 무료 공개, 명시된 라이선스 확인 안 됨 | https://s3-us-west-1.amazonaws.com/umbrella-static/index.html |

<br>

**phishing/**

| 파일 | 출처 | 라이선스 / 약관 | 다운로드 링크 |
| --- | --- | --- | --- |
| phishtank.csv | PhishTank (Cisco Talos Intelligence Group) | 무료 공개, Terms of Use 적용 | https://www.phishtank.com/developer_info.php |
| phiusiil_phishing.csv | PhiUSIIL Phishing URL Dataset (UCI ML Repository) | CC BY 4.0 (출처 표기 시 자유 이용/재배포 가능) | https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset |
| openphish_feed.txt | OpenPhish Community Phishing Feed | **비상업적 이용만 허용, 제3자 재배포/공유 금지** (Terms of Use) | https://github.com/openphish/public_feed (feed.txt) |

⚠️ openphish_feed.txt, umbrella_top_1m.csv 두 파일은 라이선스/이용약관이 명확하지 않아 Dropbox sources.zip에 포함하지 않았습니다. 위 링크에서 각자 다운로드해 아래 위치에 저장해주세요. <br>
openphish_feed.txt → https://github.com/openphish/public_feed (feed.txt) 다운로드 후 data/sources/phishing/openphish_feed.txt로 저장 <br>
umbrella_top_1m.csv → 위 zip 다운로드 후 압축 해제, 파일명을 umbrella_top_1m.csv로 변경해 data/sources/normal/umbrella_top_1m.csv로 저장

<br><br>

**인용 / Citation**

- Majestic Million CSV by Majestic-12, licensed under a [Creative Commons Attribution 3.0 Unported License](https://creativecommons.org/licenses/by/3.0/). https://majestic.com/reports/majestic-million
- Le Pochat, V., Van Goethem, T., Tajalizadehkhoob, S., Korczyński, M., & Joosen, W. (2019). *Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation.* NDSS 2019. https://tranco-list.eu/
- Cisco Umbrella Popularity List. https://umbrella.cisco.com
- PhishTank, operated by Cisco Talos Intelligence Group. https://www.phishtank.com
- Prasad, A. & Chandra, S. (2024). *PhiUSIIL Phishing URL (Website)* [Dataset]. UCI Machine Learning Repository, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). https://doi.org/10.1016/j.cose.2023.103545
- OpenPhish Community Phishing Feed (Non-commercial use only). https://openphish.com