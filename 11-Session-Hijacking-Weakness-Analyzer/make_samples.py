"""Creates fake lab capture data. Tokens are random or made up, no real systems."""
import base64, hashlib, json, random
random.seed(11)
hexs = lambda n: "".join(random.choice("0123456789abcdef") for _ in range(n))
b64 = lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")
apps = [
    {"name": "lab-shop", "tokens": [str(100200 + i * 7) for i in range(8)], "pre_login_token": "100193", "post_login_token": "100193",
     "cookie_flags": [], "max_age_hours": 720, "token_in_url": True, "valid_after_logout": True, "accepted_from_other_ip": True},
    {"name": "lab-forum", "tokens": [b64(f"user{u}:{1760000000 + u * 60}") for u in range(5)], "pre_login_token": "x1", "post_login_token": "x2",
     "cookie_flags": ["HttpOnly"], "max_age_hours": 48, "token_in_url": False, "valid_after_logout": True, "accepted_from_other_ip": True},
    {"name": "lab-legacy", "tokens": [hashlib.md5(str(1760000000 + i).encode()).hexdigest()[:8] for i in range(6)], "pre_login_token": "a1", "post_login_token": "a2",
     "cookie_flags": ["Secure"], "max_age_hours": 24, "token_in_url": False, "valid_after_logout": False, "accepted_from_other_ip": True},
    {"name": "lab-bank", "tokens": [hexs(32) for _ in range(8)], "pre_login_token": hexs(32), "post_login_token": hexs(32),
     "cookie_flags": ["Secure", "HttpOnly", "SameSite"], "max_age_hours": 1, "token_in_url": False, "valid_after_logout": False, "accepted_from_other_ip": False},
]
json.dump({"note": "fake lab capture", "apps": apps}, open("samples/capture.json", "w"), indent=2)
