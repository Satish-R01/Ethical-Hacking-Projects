import re
import xml.etree.ElementTree as ET
from pathlib import Path

A = "{http://schemas.android.com/apk/res/android}"
REF = {
    "MA01": "MASVS-RESILIENCE / M7; CEH M17; T1404",
    "MA02": "MASVS-STORAGE / M9; CEH M17",
    "MA03": "MASVS-PLATFORM / M8; CEH M17; T1404",
    "MA04": "MASVS-NETWORK / M5; CEH M17; T1040",
    "MA05": "MASVS-PRIVACY / M6; CEH M17",
    "MA06": "MASVS-STORAGE / M9; T1552.001",
    "MA07": "MASVS-CRYPTO / M10; CEH M20",
    "MA08": "MASVS-PLATFORM / M4; CEH M17",
    "MA09": "MASVS-NETWORK / M5; T1557",
    "MA10": "MASVS-STORAGE / M9",
    "MA11": "MASVS-STORAGE / M9; T1005",
    "MA12": "MASVS-CODE / M8",
}
FIX = {
    "MA01": "Remove android:debuggable from release builds.",
    "MA02": "Set allowBackup=false or define backup rules that exclude sensitive data.",
    "MA03": "Set exported=false or protect the component with a signature permission, and validate every Intent extra.",
    "MA04": "Disable cleartext traffic and use HTTPS with certificate pinning.",
    "MA05": "Drop permissions the features do not need.",
    "MA06": "Remove secrets from the app. Use server side tokens and the Keystore.",
    "MA07": "Use AES-GCM and SHA-256 or better, keys from the Android Keystore.",
    "MA08": "Disable JavaScript and file access for untrusted URLs, allow-list hosts, avoid addJavascriptInterface.",
    "MA09": "Remove trust-all TrustManagers and permissive hostname verifiers.",
    "MA10": "Use MODE_PRIVATE and EncryptedSharedPreferences.",
    "MA11": "Do not log credentials or tokens. Strip Log calls in release.",
    "MA12": "Raise targetSdkVersion to a supported level.",
}
NAMES = {
    "MA01": "App is debuggable", "MA02": "Backup allowed", "MA03": "Exported component without permission",
    "MA04": "Cleartext traffic allowed", "MA05": "Risky permission set", "MA06": "Hardcoded secret in code",
    "MA07": "Weak cryptography", "MA08": "Risky WebView settings", "MA09": "TLS validation disabled",
    "MA10": "World readable storage", "MA11": "Sensitive data in logs", "MA12": "Outdated targetSdkVersion",
}


def _f(cfg, rule, obj, detail, score=None):
    return {"rule": rule, "name": NAMES[rule], "object": obj, "score": score if score is not None else cfg["weights"][rule],
            "ref": REF[rule], "detail": detail, "fix": FIX[rule]}


def analyze_manifest(path, cfg):
    root = ET.parse(path).getroot()
    pkg = root.get("package", "?")
    out, comps = [], []
    app = root.find("application")
    if app is not None:
        if app.get(A + "debuggable") == "true":
            out.append(_f(cfg, "MA01", pkg, "android:debuggable=true"))
        if app.get(A + "allowBackup") == "true":
            out.append(_f(cfg, "MA02", pkg, "android:allowBackup=true (adb backup can copy app data)"))
        if app.get(A + "usesCleartextTraffic") == "true":
            out.append(_f(cfg, "MA04", pkg, "usesCleartextTraffic=true"))
        for tag in ("activity", "service", "receiver", "provider"):
            for c in app.findall(tag):
                name = c.get(A + "name", "").lstrip(".")
                exported = c.get(A + "exported")
                has_filter = c.find("intent-filter") is not None
                is_exp = exported == "true" or (exported is None and has_filter)
                launcher = any(cat.get(A + "name") == "android.intent.category.LAUNCHER" for cat in c.iter("category"))
                protected = c.get(A + "permission") is not None
                comps.append(name)
                if is_exp and not protected and not launcher:
                    out.append(_f(cfg, "MA03", f"{pkg}.{name}", f"<{tag}> exported without permission" + (" (deep link)" if list(c.iter("data")) else "")))
    perms = [p.get(A + "name", "").split(".")[-1] for p in root.findall("uses-permission")]
    risky = [p for p in perms if p in cfg["dangerous_permissions"]]
    if risky:
        s = min(cfg["dangerous_permission_cap"], sum(cfg["dangerous_permissions"][p] for p in risky)) + cfg["weights"]["MA05"] - 20
        out.append(_f(cfg, "MA05", pkg, "permissions: " + ", ".join(risky), max(10, s)))
    sdk = root.find("uses-sdk")
    if sdk is not None and int(sdk.get(A + "targetSdkVersion", "99")) < cfg["min_target_sdk"]:
        out.append(_f(cfg, "MA12", pkg, f"targetSdkVersion={sdk.get(A + 'targetSdkVersion')} < {cfg['min_target_sdk']}"))
    return pkg, out


def analyze_network_config(path, cfg):
    out = []
    t = Path(path).read_text(encoding="utf-8")
    if re.search(r'cleartextTrafficPermitted="true"', t):
        out.append(_f(cfg, "MA04", Path(path).name, "cleartextTrafficPermitted=true in network security config"))
    if re.search(r'<certificates\s+src="user"', t):
        out.append(_f(cfg, "MA09", Path(path).name, "user-installed CAs are trusted (interception friendly)", 35))
    return out


SECRET = re.compile(r'String\s+(\w*(?:api[_-]?key|secret|password|token)\w*)\s*=\s*"([^"\n]{8,})"', re.I)
RULES_SRC = [
    ("MA07", re.compile(r'Cipher\.getInstance\("(?:DES|RC4|[A-Za-z0-9]+/ECB)[^"]*"\)|MessageDigest\.getInstance\("(?:MD5|SHA-?1)"\)')),
    ("MA09", re.compile(r"ALLOW_ALL_HOSTNAME_VERIFIER|checkServerTrusted\([^)]*\)\s*\{\s*\}")),
    ("MA10", re.compile(r"MODE_WORLD_(?:READABLE|WRITEABLE)")),
    ("MA11", re.compile(r'Log\.[dvi]\([^;]*(?:password|passwd|token|secret)', re.I)),
]


def analyze_source(path, cfg):
    text = Path(path).read_text(encoding="utf-8", errors="ignore")
    cls = Path(path).stem
    out = []
    for m in SECRET.finditer(text):
        v = m.group(2)
        if not v.startswith(("http", "$")):
            out.append(_f(cfg, "MA06", cls, f"{m.group(1)} = <literal, {len(v)} chars> (value not printed)"))
    for rule, rx in RULES_SRC:
        for m in rx.finditer(text):
            line = text[:m.start()].count("\n") + 1
            out.append(_f(cfg, rule, cls, f"{Path(path).name}:{line} {m.group(0)[:50]}"))
    if "setJavaScriptEnabled(true)" in text:
        extra = [k for k in ("setAllowFileAccess(true)", "addJavascriptInterface", "getQueryParameter") if k in text]
        out.append(_f(cfg, "MA08", cls, "JavaScript enabled" + (" + " + ", ".join(extra) if extra else "")))
    return out
