"""Each check returns paths: dict(id, host, vector, technique, ceh, effort, impact, detail, fix)."""
import re


def _p(h, id_, vector, tech, effort, impact, detail, fix):
    return {"host": h["host"], "id": id_, "vector": vector, "technique": tech, "effort": effort, "impact": impact,
            "detail": detail, "fix": fix, "ceh": "Module 06 - System Hacking (escalating privileges)"}


def _bin(path):
    return re.sub(r"\.\d+(\.\d+)*$", "", path.rstrip("/").split("/")[-1]) or path


def suid(h, cfg):
    out = []
    for p in h.get("suid", []):
        b = _bin(p)
        if b in cfg["gtfo_bins"]:
            out.append(_p(h, "PE-SUID", "SUID binary " + p, "T1548.001", "low", "root", "%s: %s" % (b, cfg["gtfo_bins"][b]), "Remove the SUID bit (chmod u-s) or the package."))
        elif b not in cfg["standard_suid"]:
            out.append(_p(h, "PE-SUID-ODD", "Unusual SUID binary " + p, "T1548.001", "medium", "root", "not in the standard SUID list, review it", "Check why it is SUID, remove if not needed."))
    return out


def sudo(h, cfg):
    out = []
    for r in h.get("sudo", []):
        nopw = "NOPASSWD" in r
        if re.search(r"\(ALL(:ALL)?\)\s+(NOPASSWD:\s*)?ALL$", r.strip()) or r.strip().endswith(") ALL"):
            out.append(_p(h, "PE-SUDO-ALL", "sudo rule: " + r, "T1548.003", "low" if nopw else "medium", "root",
                          "full sudo; needs the user's password" if not nopw else "full passwordless sudo", "Limit sudo to named commands."))
            continue
        for b in cfg["gtfo_bins"]:
            if re.search(r"/%s(\s|$)" % re.escape(b), r):
                out.append(_p(h, "PE-SUDO-BIN", "sudo rule: " + r, "T1548.003", "low" if nopw else "medium", "root",
                              "%s: %s" % (b, cfg["gtfo_bins"][b]), "Use sudoedit or a wrapper script; avoid NOPASSWD on shell-capable tools."))
    return out


def capabilities(h, cfg):
    out = []
    for c in h.get("capabilities", []):
        path, _, caps = c.partition(" = ")
        bad = [x for x in cfg["dangerous_caps"] if x in caps]
        if bad:
            b = _bin(path.split("/")[-1])
            tool = b in cfg["gtfo_bins"]
            out.append(_p(h, "PE-CAP", "File capability on " + path, "T1548", "low" if tool else "medium",
                          "root" if "setuid" in caps or "dac_override" in caps else "read_secrets", "%s on %s" % (",".join(bad), path),
                          "Remove with setcap -r; give only cap_net_bind_service style caps."))
    return out


def cron(h, cfg):
    out = []
    for c in h.get("cron", []):
        m = c["script_mode"]
        if c["runs_as"] == "root" and (m[8] == "w" or c["script_owner"] != "root"):
            out.append(_p(h, "PE-CRON", "Root cron runs writable script " + c["script"], "T1053.003", "low", "root",
                          "%s (mode %s, owner %s) from %s" % (c["script"], m, c["script_owner"], c["file"]), "chown root and chmod 755, check the whole path."))
    return out


def path_hijack(h, cfg):
    return [_p(h, "PE-PATH", "Writable PATH dir " + d, "T1574.007", "medium", "root", "a privileged script that calls a command by bare name can be hijacked", "Remove write access or the dir from PATH.")
            for d in h.get("writable_path_dirs", [])]


def file_perms(h, cfg):
    out = []
    f = h.get("files", {})
    if f.get("/etc/passwd", "-rw-r--r--")[8] == "w":
        out.append(_p(h, "PE-PASSWD", "World-writable /etc/passwd", "T1222.002", "low", "root", "a new UID 0 user can be added", "chmod 644 /etc/passwd."))
    if f.get("/etc/shadow", "-rw-r-----")[7] == "r":
        out.append(_p(h, "PE-SHADOW", "World-readable /etc/shadow", "T1003.008", "medium", "read_secrets", "hashes can be cracked offline", "chmod 640 and group shadow."))
    return out


def groups(h, cfg):
    out = []
    for g in h.get("groups", []):
        if g in ("docker", "lxd"):
            out.append(_p(h, "PE-GROUP", "User is in group " + g, "T1611", "low", "root", "container with host mount gives root on the host", "Remove from group, use rootless containers."))
        if g in ("disk", "adm") and g == "disk":
            out.append(_p(h, "PE-GROUP", "User is in group disk", "T1006", "medium", "read_secrets", "raw disk read", "Remove from group."))
    return out


def nfs(h, cfg):
    return [_p(h, "PE-NFS", "NFS export with no_root_squash: " + e, "T1021", "medium", "root", "a root user on a client can plant a SUID file", "Use root_squash and restrict clients.")
            for e in h.get("nfs_exports", []) if "no_root_squash" in e]


def history(h, cfg):
    return [_p(h, "PE-CREDS", "Password in shell history", "T1552.003", "low", "read_secrets", "lab value found: " + x.split("-p")[-1][:10] + "...", "Clear history, use config files with 600 mode, rotate the password.")
            for x in h.get("history_hints", []) if "-p" in x]


def _ver(v):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3] + [0] * 3)[:3]


def kernel(h, cfg):
    out, v = [], _ver(h.get("kernel", "0"))
    for k in cfg["kernel_ranges"]:
        if _ver(k["min"]) <= v < _ver(k["fixed"]):
            out.append(_p(h, "PE-KERNEL", "Kernel %s matches %s" % (h["kernel"], k["name"]), k["technique"], "medium", "root",
                          "simplified lab range %s to <%s, distro backports not checked" % (k["min"], k["fixed"]), "Patch the kernel and reboot."))
    return out


ALL = [suid, sudo, capabilities, cron, path_hijack, file_perms, groups, nfs, history, kernel]


def run_all(h, cfg):
    paths = []
    for c in ALL:
        paths.extend(c(h, cfg))
    return paths
