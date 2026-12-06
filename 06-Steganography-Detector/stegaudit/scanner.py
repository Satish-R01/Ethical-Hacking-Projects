import hashlib
import os

from . import detectors, images


def scan_file(path, cfg):
    with open(path, "rb") as f:
        data = f.read()
    name = os.path.basename(path)
    res = {"file": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()[:16], "type": images.kind(data),
           "findings": [], "stats": {}, "errors": []}
    k = res["type"]
    if k == "unknown":
        if os.path.splitext(name)[1].lower() in cfg["text_ext"]:
            res["type"] = "text"
            res["findings"] += detectors.text_stego(path, data, cfg)
        else:
            res["errors"].append("unsupported file type")
        return _score(res)
    chunks = images.png_chunks(data) if k == "png" else None
    if chunks:
        res["findings"] += detectors.png_structure(chunks, cfg)
    res["findings"] += detectors.trailer(data, k, chunks, cfg)
    try:
        samples = images.bmp_samples(data) if k == "bmp" else images.png_samples(data, chunks) if k == "png" else None
    except (images.ImageError, ValueError, KeyError, IndexError) as e:
        samples = None
        res["errors"].append("pixel test skipped: %s" % e)
    if samples:
        f, st = detectors.lsb_tests(samples, cfg)
        res["findings"] += f
        res["stats"] = st
    return _score(res)


def _score(res):
    s = min(100, sum(f["points"] for f in res["findings"]))
    res["score"] = s
    res["verdict"] = "stego-confirmed" if s >= 60 else "suspicious" if s >= 30 else "clean"
    return res


def scan_dir(path, cfg):
    files = [os.path.join(path, n) for n in sorted(os.listdir(path)) if os.path.isfile(os.path.join(path, n))]
    return [scan_file(p, cfg) for p in files]
