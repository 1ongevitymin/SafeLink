import requests
from app.core.config import settings

SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


def check_safe_browsing(url: str) -> dict:
    print("SAFE_BROWSING CALLED")

    if not settings.SAFE_BROWSING_ENABLED:
        print("SB disabled")
        return {
            "safe_browsing_hit": False,
            "safe_browsing_threats": [],
            "safe_browsing_available": False,
        }

    if not settings.SAFE_BROWSING_API_KEY:
        print("SB no API key")
        return {
            "safe_browsing_hit": False,
            "safe_browsing_threats": [],
            "safe_browsing_available": False,
        }

    payload = {
        "client": {
            "clientId": settings.SAFE_BROWSING_CLIENT_ID,
            "clientVersion": settings.SAFE_BROWSING_CLIENT_VERSION,
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [
                {"url": url}
            ],
        },
    }

    try:
        response = requests.post(
            f"{SAFE_BROWSING_URL}?key={settings.SAFE_BROWSING_API_KEY}",
            json=payload,
            timeout=settings.SAFE_BROWSING_TIMEOUT,
        )

        print("SB status:", response.status_code)
        print("SB raw:", response.text)

        response.raise_for_status()

        data = response.json()
        print("SB parsed:", data)

        matches = data.get("matches", [])

        threats = sorted(
            {
                match.get("threatType", "UNKNOWN")
                for match in matches
                if match.get("threatType")
            }
        )

        return {
            "safe_browsing_hit": bool(matches),
            "safe_browsing_threats": threats,
            "safe_browsing_available": True,
        }

    except Exception as e:
        print("SAFE BROWSING ERROR:", e)
        return {
            "safe_browsing_hit": False,
            "safe_browsing_threats": [],
            "safe_browsing_available": False,
        }