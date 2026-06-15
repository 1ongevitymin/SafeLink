urls = [
    # 경기대학교 (20개)
    'https://www.kyonggi.ac.kr/',
    'https://kutis.kyonggi.ac.kr/webkutis/index.jsp',
    'http://sugang.kyonggi.ac.kr/',
    'https://lms.kyonggi.ac.kr/',
    'https://library.kyonggi.ac.kr/',
    'https://job.kyonggi.ac.kr/',
    'https://ctl.kyonggi.ac.kr/',
    'https://www.kyonggi.ac.kr/international_kgu/index.do',
    'https://www.kyonggi.ac.kr/www/selectTnSchafsSchdulListUS.do?key=5695&sc1=10',
    'https://www.kyonggi.ac.kr/u_computer/index.do',
    'https://www.kyonggi.ac.kr/www/contents.do?key=5086',
    'https://dorm.kyonggi.ac.kr/',
    'https://enter.kyonggi.ac.kr/',
    'https://www.ekgu.ac.kr/',
    'https://www.kyonggi.ac.kr/u_ai/index.do',
    'https://www.kyonggi.ac.kr/u_security/index.do',
    'https://barun.kyonggi.ac.kr/',
    'https://www.kyonggi.ac.kr/www/contents.do?key=9853',
    'https://www.kyonggi.ac.kr/www/selectTnRstrntMenuListU.do?key=7138&sc1=30&',
    'https://kgugrad.copykiller.com/welcome',
    # 검색 / 포털 (5개)
    'https://www.naver.com/',
    'https://www.google.com/',
    'https://www.daum.net/',
    'https://academic.naver.com/',
    'https://scholar.google.com/',
    # 커뮤니티 / SNS (8개)
    'https://everytime.kr/',
    'https://www.instagram.com/',
    'https://www.youtube.com/',
    'https://x.com/',
    'https://www.facebook.com/',
    'https://story.kakao.com/',
    'https://www.tiktok.com/',
    'https://www.dcinside.com/',
    # 메신저 / 이메일 (5개)
    'https://web.kakao.com/',
    'https://mail.naver.com/',
    'https://mail.google.com/',
    'https://outlook.live.com/',
    'https://cafe.naver.com/',
    # 쇼핑 (6개)
    'https://www.coupang.com/',
    'https://shopping.naver.com/',
    'https://www.musinsa.com/',
    'https://www.oliveyoung.co.kr/',
    'https://www.daangn.com/',
    'https://m.bunjang.co.kr/',
    # 배달 / 음식 (4개)
    'https://www.baemin.com/',
    'https://www.yogiyo.co.kr/',
    'https://www.coupangeats.com/',
    'https://www.siksinhot.com/',
    # 동영상 / 스트리밍 (5개)
    'https://www.netflix.com/',
    'https://watcha.com/',
    'https://www.wavve.com/',
    'https://www.tving.com/',
    'https://music.youtube.com/',
    # 학습 / 정보 (6개)
    'https://namu.wiki/',
    'https://ko.wikipedia.org/',
    'https://chatgpt.com/',
    'https://claude.ai/',
    'https://www.notion.so/',
    'https://www.law.go.kr/',
    # 취업 / 알바 (4개)
    'https://www.alba.co.kr/',
    'https://www.albamon.com/',
    'https://www.saramin.co.kr/',
    'https://www.linkedin.com/',
    # 금융 / 공공 (5개)
    'https://www.gov.kr/',
    'https://www.hometax.go.kr/',
    'https://www.nhis.or.kr/',
    'https://www.toss.im/',
    'https://www.kakaobank.com/',
    # 지도 / 교통 (2개)
    'https://map.naver.com/',
    'https://map.kakao.com/',
]

with open('data/test_realworld.txt', 'w', encoding='utf-8') as f:
    f.write('\n'.join(urls))

print('생성 완료:', len(urls), '개')