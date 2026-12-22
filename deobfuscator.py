import base64
import re
import urllib.parse

URL_REGEX = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
BASE64_REGEX = re.compile(r"(?:[A-Za-z0-9+/]{4}){6,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")

def try_decode_base64(b64_str: str) -> list[str]:
    results = []
    padded = b64_str + "=" * ((4 - len(b64_str) % 4) % 4)
    try:
        raw = base64.b64decode(padded)
        try:
            utf16_text = raw.decode("utf-16le").strip("\x00")
            if sum(c.isprintable() for c in utf16_text) / max(len(utf16_text), 1) > 0.8:
                results.append(utf16_text)
        except Exception:
            pass
        try:
            utf8_text = raw.decode("utf-8").strip("\x00")
            if sum(c.isprintable() for c in utf8_text) / max(len(utf8_text), 1) > 0.8:
                if utf8_text not in results:
                    results.append(utf8_text)
        except Exception:
            pass
    except Exception:
        pass
    return results

def analyze_payloads(raw_strings: list[str]) -> dict:
    decoded_layers = []
    extracted_urls = set()
    extracted_ips = set()

    for item in raw_strings:
        if not item:
            continue
        unquoted = urllib.parse.unquote(item)
        if unquoted != item:
            decoded_layers.append(unquoted)

        extracted_urls.update(URL_REGEX.findall(unquoted))
        extracted_ips.update(IP_REGEX.findall(unquoted))

        for match in BASE64_REGEX.findall(unquoted):
            decoded_candidates = try_decode_base64(match)
            for candidate in decoded_candidates:
                decoded_layers.append(candidate)
                extracted_urls.update(URL_REGEX.findall(candidate))
                extracted_ips.update(IP_REGEX.findall(candidate))

                for nested_match in BASE64_REGEX.findall(candidate):
                    for nested_candidate in try_decode_base64(nested_match):
                        decoded_layers.append(nested_candidate)
                        extracted_urls.update(URL_REGEX.findall(nested_candidate))
                        extracted_ips.update(IP_REGEX.findall(nested_candidate))

    return {
        "decoded_commands": list(set(decoded_layers)),
        "c2_urls": list(extracted_urls),
        "c2_ips": list(extracted_ips),
    }
