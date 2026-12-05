from typing import Dict, Tuple


def map_link(res: Dict) -> str:
    lat = res.get("latitude")
    lon = res.get("longitude")
    if lat is None or lon is None:
        return ""
    return f"https://www.google.com/maps?q={lat},{lon}"


def place_text(res: Dict) -> Tuple[str, str]:
    place = ", ".join(p for p in (res.get("city"), res.get("country")) if p)
    lat, lon = res.get("latitude"), res.get("longitude")
    coords = f" ({lat}, {lon})" if lat is not None and lon is not None else ""
    return place, coords
