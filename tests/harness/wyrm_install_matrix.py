"""Fresh `pip install wyrmwood` on each Python; smoke-test the result.

Manual harness (not collected by pytest). Paths are overridable:

    WYRM_PYTHONS="3.11=/usr/bin/python3.11,3.12=/usr/bin/python3.12"
    WYRM_SCENARIO_PCAP=/path/scenario.pcap
    WYRM_SCENARIO_CONFIG=/path/cfg.json

Without WYRM_PYTHONS it uses every python3.X (3.10-3.14) found in PATH.
"""
import os, pathlib, shutil, subprocess, sys, textwrap

PYS = {}
for item in (os.environ.get("WYRM_PYTHONS") or "").split(","):
    if "=" in item:
        ver, path = item.split("=", 1)
        PYS[ver.strip()] = path.strip()
if not PYS:
    for ver in ("3.10", "3.11", "3.12", "3.13", "3.14"):
        found = shutil.which(f"python{ver}")
        if found:
            PYS[ver] = found
PCAP = os.environ.get("WYRM_SCENARIO_PCAP", "/home/claude/scenario/scenario.pcap")
CFG = os.environ.get("WYRM_SCENARIO_CONFIG", "/home/claude/scenario/cfg.json")
IMPORT_ALL = textwrap.dedent("""
    import importlib, pkgutil, sys, warnings
    warnings.simplefilter("always")
    bad = []
    for top in ("wyrmtap", "wyrm", "wyrm_ids", "wyrm_vpn", "wyrm_pot", "wyrm_canary", "wyrm_uplink"):
        try:
            pkg = importlib.import_module(top)
        except Exception as e:
            bad.append((top, repr(e)[:90])); continue
        for m in pkgutil.walk_packages(getattr(pkg, "__path__", []), top + "."):
            if m.name.endswith("__main__"):
                continue
            try:
                importlib.import_module(m.name)
            except Exception as e:
                bad.append((m.name, repr(e)[:90]))
    print("IMPORT_FAIL", bad)
""")


def run(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=240, **kw)
    return r.returncode, (r.stdout + r.stderr).strip()


for ver, py in sorted(PYS.items()):
    venv = f"/tmp/mx/{ver}"
    subprocess.run(["rm", "-rf", venv]); os.makedirs("/tmp/mx", exist_ok=True)
    made = subprocess.run([py, "-m", "venv", venv], capture_output=True)
    if made.returncode:
        print(f"\n=== Python {ver}: no usable interpreter at {py}; skipped")
        continue
    rc, out = run([f"{venv}/bin/pip", "install", "-q", "--disable-pip-version-check", "wyrmwood"])
    print(f"\n=== Python {ver}: pip install wyrmwood -> rc={rc}")
    if rc:
        print("   " + "\n   ".join(out.splitlines()[-4:])); continue
    rc, v = run([f"{venv}/bin/wyrm", "--version"]); print("   wyrm --version:", v)
    rc, out = run([f"{venv}/bin/python", "-W", "always", "-c", IMPORT_ALL])
    print("   ", next((l for l in out.splitlines() if l.startswith("IMPORT_FAIL")), out[-200:]))
    warns = sorted({l.split(": ", 1)[-1][:90] for l in out.splitlines() if "Warning" in l})
    print("    warnings on import:", warns[:4] or "none")
    env = dict(os.environ, WYRM_CONFIG=CFG)
    rc, out = run([f"{venv}/bin/wyrm", "detect", "--json", PCAP], env=env)
    n = out.count('"type"') if rc in (0, 1) else -1
    print(f"    detect rc={rc} alerts={n}  (compare across interpreters)")
    if rc not in (0, 1):
        print("   ", out[-300:])
