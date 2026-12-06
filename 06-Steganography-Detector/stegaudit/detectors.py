import os

from . import images, lsb, stats


def finding(cfg, key, sev, title, evidence):
    m = cfg["mapping"][key]
    return {"id": key, "severity": sev, "title": title, "evidence": evidence, "points": cfg["points"][key],
            "ceh": m["ceh"], "mitre": m["mitre"]}


def printable(b):
    return sum(1 for x in b if 32 <= x < 127 or x in (9, 10, 13)) / max(len(b), 1)


def trailer(data, k, chunks, cfg):
    end = images.end_offset(data, k, chunks)
    out = []
    if end is None or end >= len(data):
        return out
    extra = data[end:]
    if k == "bmp" and len(extra) < cfg["trailer_min_bytes"]:
        return out
    if len(extra) >= cfg["trailer_min_bytes"]:
        out.append(finding(cfg, "trailer", "high", "Data hidden after the end of the image",
                           "%d bytes after offset %d, preview: %r" % (len(extra), end, extra[:40])))
        for name, sig in cfg["risky_signatures"].items():
            pos = extra.find(bytes.fromhex(sig))
            if pos != -1:
                out.append(finding(cfg, "signature", "critical", "Hidden %s file inside the trailer" % name,
                                   "%s signature at trailer offset %d" % (name, pos)))
    return out


def png_structure(chunks, cfg):
    out = []
    known = {"IHDR", "PLTE", "IDAT", "IEND", "tRNS", "gAMA", "cHRM", "sRGB", "iCCP", "sBIT", "bKGD", "hIST", "pHYs",
             "sPLT", "tIME", "tEXt", "zTXt", "iTXt"}
    for c in chunks:
        if not c["crc_ok"]:
            out.append(finding(cfg, "crc_bad", "low", "PNG chunk with bad CRC", "chunk %s at len %d" % (c["type"], c["len"])))
        if c["type"] not in known:
            out.append(finding(cfg, "odd_chunk", "high", "Unknown private PNG chunk '%s'" % c["type"],
                               "%d bytes, preview %r" % (c["len"], c["body"][:30])))
        if c["type"] in ("tEXt", "zTXt", "iTXt") and c["len"] > 200:
            out.append(finding(cfg, "odd_chunk", "medium", "Very large text chunk", "%s has %d bytes" % (c["type"], c["len"])))
    return out


def lsb_tests(samples, cfg):
    out = []
    bs = cfg["block_samples"]
    blocks = [samples[i:i + bs] for i in range(0, len(samples) - bs + 1, bs)]
    ps = [stats.pov_chi(b) for b in blocks]
    hot = [i for i, p in enumerate(ps) if p > cfg["embed_p_threshold"]]
    # embedding is sequential from the start, so look at the leading run of equalised blocks
    run = 0
    for p in ps:
        if p > cfg["embed_p_threshold"]:
            run += 1
        else:
            break
    if run >= cfg["min_stego_blocks"]:
        out.append(finding(cfg, "lsb_chi", "high", "LSB plane looks embedded (chi-square, pairs of values)",
                           "first %d of %d blocks equalised (p>%.2f), about %d bytes of payload" % (
                               run, len(blocks), cfg["embed_p_threshold"], run * bs // 8)))
    head = lsb.extract_bytes(samples, 64)
    magic = cfg["lab_magic"].encode()
    if head[:4] == magic:
        msg = lsb.extract(samples, magic)
        out.append(finding(cfg, "lsb_text", "critical", "Readable hidden message in the LSB plane (lab header found)",
                           "message: %r" % (msg[:60] if msg else b"")))
    elif printable(head) >= cfg["printable_ratio"]:
        out.append(finding(cfg, "lsb_text", "critical", "LSB plane starts with readable text",
                           "first LSB bytes: %r" % head[:40]))
    return out, {"blocks": len(blocks), "hot_blocks": len(hot), "leading_run": run}


def text_stego(path, data, cfg):
    out = []
    try:
        txt = data.decode("utf-8")
    except UnicodeDecodeError:
        return out
    zw = sum(txt.count(ch) for ch in cfg["zero_width"])
    if zw >= 8:
        out.append(finding(cfg, "text_stego", "high", "Zero-width characters hide data in text", "%d invisible characters" % zw))
    trail = [ln for ln in txt.split("\n") if ln != ln.rstrip(" \t")]
    mixed = sum(1 for ln in trail if ln.endswith((" ", "\t")) and (" \t" in ln[len(ln.rstrip()):] or ln.endswith("\t")))
    if len(trail) >= 5 and mixed >= 3:
        out.append(finding(cfg, "text_stego", "medium", "Trailing space/tab patterns (SNOW style whitespace stego)",
                           "%d lines end with spaces or tabs, %d mix both" % (len(trail), mixed)))
    return out
